// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! Windows: the program a pending administrator prompt is for, and starting a program elevated
//! as a user without their password (`desktop.temporary_admin@1` `uac_tile`, the Ask IT tile;
//! docs/contracts/v1.md §18, PLAN.md "Temporary admin rights").
//!
//! **Security-relevant** (owner's review): this module makes administrator tokens. It only ever
//! runs inside the agent service (SYSTEM), is reached only for a request the agent granted (an
//! admin's signed approval naming the program's digest, or the policy's auto-approve list), and
//! starts exactly the program Windows named in the prompt, after checking its hash again.
//!
//! - [`prompt_program`] reads the prompt's program from Windows: `consent.exe` is started by the
//!   AppInfo service as `consent.exe <AppInfo pid> <length> <address>`, the address of the
//!   elevation request in AppInfo's memory. The agent reads that block (never more than
//!   [`MAX_BLOCK`] bytes) and takes the program and command line from it
//!   ([`program_from_block`]); the result is only used after the file was found and hashed.
//! - [`start_elevated`] logs the user on with S4U (`LsaLogonUser`, no password: the agent holds
//!   SeTcbPrivilege), adds the logon SID of the user's desktop session so the program can use
//!   that desktop, checks that the token is the requester's and elevated, and starts the
//!   program in that session with `CreateProcessAsUserW`. Every handle is closed on every path.
//!
//! The parsing helpers are plain Rust and tested on every platform; the Windows calls are in
//! [`win`].

/// Longest elevation request block read from AppInfo.
pub const MAX_BLOCK: usize = 64 * 1024;

/// `consent.exe <AppInfo pid> <length> <address>`: the three numbers. The address is written
/// in hexadecimal (16 digits on 64-bit Windows); a shorter all-decimal token is read as decimal.
pub fn parse_consent_args(cmdline: &str) -> Option<(u32, usize, u64)> {
    let args = split_command_line(cmdline);
    // The program itself, then the three numbers (anything after them is ignored).
    let nums: Vec<&String> = args.iter().skip(1).take(3).collect();
    if nums.len() != 3 {
        return None;
    }
    let pid = nums[0].parse::<u32>().ok()?;
    let len = nums[1].parse::<usize>().ok()?;
    let a = nums[2].trim_start_matches("0x");
    let addr = if a.len() == 16 || a.chars().any(|c| c.is_ascii_alphabetic()) {
        u64::from_str_radix(a, 16).ok()?
    } else {
        a.parse::<u64>().ok()?
    };
    (pid != 0 && len > 0 && addr != 0).then_some((pid, len.min(MAX_BLOCK), addr))
}

/// UTF-16LE strings in a memory block: runs of printable characters ending in a NUL, at least
/// `min` characters, at even offsets.
pub fn utf16_strings(block: &[u8], min: usize) -> Vec<String> {
    let units: Vec<u16> = block
        .as_chunks::<2>()
        .0
        .iter()
        .map(|c| u16::from_le_bytes(*c))
        .collect();
    let mut out = vec![];
    let mut cur: Vec<u16> = vec![];
    for &u in &units {
        let printable = u >= 0x20 && u != 0x7f && !(0xd800..=0xdfff).contains(&u);
        if printable {
            cur.push(u);
            continue;
        }
        if u == 0 && cur.len() >= min {
            out.push(String::from_utf16_lossy(&cur));
        }
        cur.clear();
    }
    out
}

/// A local absolute file path (`C:\…`), never a UNC or device path.
pub fn is_local_path(s: &str) -> bool {
    let b = s.as_bytes();
    b.len() > 3
        && b[0].is_ascii_alphabetic()
        && b[1] == b':'
        && b[2] == b'\\'
        && !s.contains(['\n', '\r', '"', '*', '?', '<', '>', '|'])
}

/// The program and arguments of an elevation request block: the first local absolute path is
/// the program; the first longer string that names the program's file is its command line,
/// split by Windows' rules, with the program's full path as `argv[0]`. `None` when the block
/// names no program (a COM or other Windows component asked).
pub fn program_from_block(block: &[u8]) -> Option<Vec<String>> {
    let strings = utf16_strings(block, 3);
    let program = strings.iter().find(|s| is_local_path(s))?.clone();
    let file = program
        .rsplit('\\')
        .next()
        .unwrap_or(&program)
        .to_ascii_lowercase();
    let cmdline = strings
        .iter()
        .find(|s| **s != program && s.len() > file.len() && s.to_ascii_lowercase().contains(&file));
    let mut argv = vec![program.clone()];
    if let Some(c) = cmdline {
        let parts = split_command_line(c);
        // The first part is the program as the caller wrote it; it must name the same file.
        if parts
            .first()
            .is_some_and(|p| p.to_ascii_lowercase().ends_with(&file))
        {
            argv.extend(parts.into_iter().skip(1));
        }
    }
    Some(argv)
}

/// Split a command line the way `CommandLineToArgvW` does: the program part ends at the first
/// space outside quotes (no escapes in it); later arguments follow the C runtime's rules for
/// quotes and backslashes.
pub fn split_command_line(s: &str) -> Vec<String> {
    let chars: Vec<char> = s.chars().collect();
    let mut i = 0;
    let mut out = vec![];
    // The program.
    let mut prog = String::new();
    if chars.first() == Some(&'"') {
        i = 1;
        while i < chars.len() && chars[i] != '"' {
            prog.push(chars[i]);
            i += 1;
        }
        i += 1;
    } else {
        while i < chars.len() && !chars[i].is_whitespace() {
            prog.push(chars[i]);
            i += 1;
        }
    }
    if prog.is_empty() && i >= chars.len() {
        return out;
    }
    out.push(prog);
    loop {
        while i < chars.len() && (chars[i] == ' ' || chars[i] == '\t') {
            i += 1;
        }
        if i >= chars.len() {
            break;
        }
        let mut arg = String::new();
        let mut quoted = false;
        while i < chars.len() {
            let c = chars[i];
            if c == '\\' {
                let mut n = 0;
                while i < chars.len() && chars[i] == '\\' {
                    n += 1;
                    i += 1;
                }
                if i < chars.len() && chars[i] == '"' {
                    arg.extend(std::iter::repeat_n('\\', n / 2));
                    if n % 2 == 1 {
                        arg.push('"');
                        i += 1;
                    }
                } else {
                    arg.extend(std::iter::repeat_n('\\', n));
                }
                continue;
            }
            if c == '"' {
                if quoted && chars.get(i + 1) == Some(&'"') {
                    // "" inside quotes: a literal quote.
                    arg.push('"');
                    i += 2;
                    continue;
                }
                quoted = !quoted;
                i += 1;
                continue;
            }
            if !quoted && (c == ' ' || c == '\t') {
                break;
            }
            arg.push(c);
            i += 1;
        }
        out.push(arg);
    }
    out
}

/// One argument quoted so [`split_command_line`] (and every program using the C runtime) reads
/// it back unchanged.
pub fn quote_arg(a: &str) -> String {
    if !a.is_empty() && !a.contains([' ', '\t', '"', '\n']) {
        return a.to_string();
    }
    let mut out = String::from("\"");
    let mut backslashes = 0;
    for c in a.chars() {
        match c {
            '\\' => backslashes += 1,
            '"' => {
                out.extend(std::iter::repeat_n('\\', backslashes * 2 + 1));
                out.push('"');
                backslashes = 0;
            }
            _ => {
                out.extend(std::iter::repeat_n('\\', backslashes));
                out.push(c);
                backslashes = 0;
            }
        }
    }
    out.extend(std::iter::repeat_n('\\', backslashes * 2));
    out.push('"');
    out
}

/// The command line for `argv`: the program always quoted (it has no escapes), then the
/// arguments.
pub fn command_line(argv: &[String]) -> String {
    let mut s = format!("\"{}\"", argv.first().map(String::as_str).unwrap_or(""));
    for a in argv.iter().skip(1) {
        s.push(' ');
        s.push_str(&quote_arg(a));
    }
    s
}

#[cfg(windows)]
pub use win::{prompt_block, prompt_program, start_as_admin, start_elevated};

#[cfg(windows)]
mod win {
    use super::*;
    use std::ffi::c_void;
    use std::io;
    use std::ptr::{null, null_mut};
    use windows_sys::Wdk::System::Threading::NtQueryInformationProcess;
    use windows_sys::Win32::Foundation::{
        CloseHandle, GetLastError, LocalFree, HANDLE, LUID, UNICODE_STRING,
    };
    use windows_sys::Win32::Security::Authentication::Identity::{
        KerbS4ULogon, LsaDeregisterLogonProcess, LsaFreeReturnBuffer, LsaLogonUser,
        LsaLookupAuthenticationPackage, LsaNtStatusToWinError, LsaRegisterLogonProcess,
        MsV1_0S4ULogon, KERB_S4U_LOGON, LSA_STRING, MSV1_0_S4U_LOGON,
    };
    use windows_sys::Win32::Security::Authentication::Identity::{
        LSA_UNICODE_STRING, SECURITY_LOGON_TYPE,
    };
    use windows_sys::Win32::Security::Authorization::ConvertStringSidToSidW;
    use windows_sys::Win32::Security::{
        AllocateLocallyUniqueId, DuplicateTokenEx, EqualSid, GetLengthSid, GetTokenInformation,
        LookupAccountSidW, SecurityImpersonation, SetTokenInformation, TokenElevation, TokenGroups,
        TokenLinkedToken, TokenPrimary, TokenSessionId, TokenUser, PSID, QUOTA_LIMITS,
        SID_AND_ATTRIBUTES, SID_NAME_USE, TOKEN_ALL_ACCESS, TOKEN_ELEVATION, TOKEN_GROUPS,
        TOKEN_LINKED_TOKEN, TOKEN_SOURCE, TOKEN_USER,
    };
    use windows_sys::Win32::System::Diagnostics::Debug::ReadProcessMemory;
    use windows_sys::Win32::System::Environment::{
        CreateEnvironmentBlock, DestroyEnvironmentBlock,
    };
    use windows_sys::Win32::System::RemoteDesktop::WTSQueryUserToken;
    use windows_sys::Win32::System::SystemInformation::GetComputerNameExW;
    use windows_sys::Win32::System::SystemServices::{
        SE_GROUP_ENABLED, SE_GROUP_ENABLED_BY_DEFAULT, SE_GROUP_LOGON_ID, SE_GROUP_MANDATORY,
        SE_GROUP_OWNER,
    };
    use windows_sys::Win32::System::Threading::{
        CreateProcessAsUserW, OpenProcess, CREATE_NEW_CONSOLE, CREATE_UNICODE_ENVIRONMENT,
        PROCESS_INFORMATION, PROCESS_QUERY_LIMITED_INFORMATION, PROCESS_VM_READ, STARTUPINFOW,
    };

    /// `ProcessCommandLineInformation` (Windows 8.1 and later).
    const PROCESS_COMMAND_LINE_INFORMATION: i32 = 60;
    #[allow(non_snake_case)]
    fn NT_SUCCESS(status: i32) -> bool {
        status >= 0
    }

    fn wide(s: &str) -> Vec<u16> {
        s.encode_utf16().chain(Some(0)).collect()
    }

    fn last(what: &str) -> io::Error {
        let e = io::Error::last_os_error();
        io::Error::new(e.kind(), format!("{what}: {e}"))
    }

    fn nt(what: &str, status: i32) -> io::Error {
        let code = unsafe { LsaNtStatusToWinError(status) };
        let e = io::Error::from_raw_os_error(code as i32);
        io::Error::new(e.kind(), format!("{what}: {e} (NTSTATUS {status:#x})"))
    }

    /// Closes a handle when dropped.
    struct Owned(HANDLE);
    impl Drop for Owned {
        fn drop(&mut self) {
            if !self.0.is_null() {
                unsafe { CloseHandle(self.0) };
            }
        }
    }

    /// A process's command line (the agent runs as SYSTEM and may read it).
    fn process_command_line(pid: u32) -> io::Result<String> {
        let h = Owned(unsafe { OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, 0, pid) });
        if h.0.is_null() {
            return Err(last("OpenProcess (consent.exe)"));
        }
        let mut buf = vec![0u64; 1024]; // 8 KiB, aligned for the UNICODE_STRING at its start
        let mut got = 0u32;
        let st = unsafe {
            NtQueryInformationProcess(
                h.0,
                PROCESS_COMMAND_LINE_INFORMATION,
                buf.as_mut_ptr() as *mut c_void,
                (buf.len() * 8) as u32,
                &mut got,
            )
        };
        if !NT_SUCCESS(st) {
            return Err(nt("NtQueryInformationProcess", st));
        }
        let us = unsafe { &*(buf.as_ptr() as *const UNICODE_STRING) };
        let start = buf.as_ptr() as usize;
        let p = us.Buffer as usize;
        let n = us.Length as usize / 2;
        // The text must lie inside the buffer the call filled.
        if us.Buffer.is_null() || p < start || p + n * 2 > start + got as usize {
            return Err(io::Error::other("unexpected command line layout"));
        }
        Ok(String::from_utf16_lossy(unsafe {
            std::slice::from_raw_parts(us.Buffer, n)
        }))
    }

    /// The program the prompt shown by `consent_pid` is for: program path, then arguments.
    pub fn prompt_program(consent_pid: u32) -> io::Result<Vec<String>> {
        let (_, block) = prompt_block(consent_pid)?;
        program_from_block(&block)
            .ok_or_else(|| io::Error::other("the prompt names no program the agent can start"))
    }

    /// consent.exe's command line and the elevation request block it points at (also for the
    /// lab spike, `examples/uac_spike.rs`).
    pub fn prompt_block(consent_pid: u32) -> io::Result<(String, Vec<u8>)> {
        let cmd = process_command_line(consent_pid)?;
        let (appinfo, len, addr) = parse_consent_args(&cmd)
            .ok_or_else(|| io::Error::other(format!("unexpected consent.exe arguments: {cmd}")))?;
        let h = Owned(unsafe { OpenProcess(PROCESS_VM_READ, 0, appinfo) });
        if h.0.is_null() {
            return Err(last("OpenProcess (AppInfo)"));
        }
        let mut block = vec![0u8; len];
        let mut read = 0usize;
        if unsafe {
            ReadProcessMemory(
                h.0,
                addr as *const c_void,
                block.as_mut_ptr() as *mut c_void,
                len,
                &mut read,
            )
        } == 0
        {
            return Err(last("ReadProcessMemory (AppInfo)"));
        }
        block.truncate(read);
        Ok((cmd, block))
    }

    /// Token information in an aligned buffer that outlives the structures read from it.
    fn info(token: HANDLE, class: i32) -> io::Result<Vec<u64>> {
        let mut len = 0u32;
        unsafe { GetTokenInformation(token, class, null_mut(), 0, &mut len) };
        if len == 0 || len > 1 << 20 {
            return Err(last("GetTokenInformation"));
        }
        let mut buf = vec![0u64; (len as usize).div_ceil(8)];
        if unsafe {
            GetTokenInformation(token, class, buf.as_mut_ptr() as *mut c_void, len, &mut len)
        } == 0
        {
            return Err(last("GetTokenInformation"));
        }
        Ok(buf)
    }

    /// A SID from its string form, freed when dropped.
    struct Sid(PSID);
    impl Sid {
        fn parse(s: &str) -> io::Result<Sid> {
            let w = wide(s);
            let mut p: PSID = null_mut();
            if unsafe { ConvertStringSidToSidW(w.as_ptr(), &mut p) } == 0 {
                return Err(last("ConvertStringSidToSidW"));
            }
            Ok(Sid(p))
        }
    }
    impl Drop for Sid {
        fn drop(&mut self) {
            unsafe { LocalFree(self.0 as _) };
        }
    }

    fn token_user_is(token: HANDLE, sid: &Sid) -> io::Result<bool> {
        let b = info(token, TokenUser)?;
        let tu = unsafe { &*(b.as_ptr() as *const TOKEN_USER) };
        Ok(unsafe { EqualSid(tu.User.Sid, sid.0) } != 0)
    }

    fn elevated(token: HANDLE) -> io::Result<bool> {
        let b = info(token, TokenElevation)?;
        Ok(unsafe { (*(b.as_ptr() as *const TOKEN_ELEVATION)).TokenIsElevated } != 0)
    }

    /// The logon SID of the token of the user signed in to `session` (it grants access to that
    /// session's window station and desktop), after checking that user is `sid`.
    fn session_logon_sid(session: u32, sid: &Sid) -> io::Result<Vec<u8>> {
        let mut t: HANDLE = null_mut();
        if unsafe { WTSQueryUserToken(session, &mut t) } == 0 {
            return Err(last("WTSQueryUserToken"));
        }
        let t = Owned(t);
        if !token_user_is(t.0, sid)? {
            return Err(io::Error::other(
                "the user signed in to that session isn't the one who asked",
            ));
        }
        let b = info(t.0, TokenGroups)?;
        let tg = unsafe { &*(b.as_ptr() as *const TOKEN_GROUPS) };
        let groups =
            unsafe { std::slice::from_raw_parts(tg.Groups.as_ptr(), tg.GroupCount as usize) };
        for g in groups {
            if g.Attributes & SE_GROUP_LOGON_ID as u32 != 0 {
                let n = unsafe { GetLengthSid(g.Sid) } as usize;
                return Ok(unsafe { std::slice::from_raw_parts(g.Sid as *const u8, n) }.to_vec());
            }
        }
        Err(io::Error::other("the session's token has no logon SID"))
    }

    /// Name and domain of an account, and whether the domain is this computer (a local account).
    fn account(sid: &Sid) -> io::Result<(String, String, bool)> {
        let mut name = [0u16; 256];
        let mut domain = [0u16; 256];
        let (mut nl, mut dl) = (name.len() as u32, domain.len() as u32);
        let mut use_: SID_NAME_USE = 0;
        if unsafe {
            LookupAccountSidW(
                null(),
                sid.0,
                name.as_mut_ptr(),
                &mut nl,
                domain.as_mut_ptr(),
                &mut dl,
                &mut use_,
            )
        } == 0
        {
            return Err(last("LookupAccountSidW"));
        }
        let name = String::from_utf16_lossy(&name[..nl as usize]);
        let domain = String::from_utf16_lossy(&domain[..dl as usize]);
        let mut comp = [0u16; 256];
        let mut cl = comp.len() as u32;
        // ComputerNameNetBIOS = 0.
        let host = if unsafe { GetComputerNameExW(0, comp.as_mut_ptr(), &mut cl) } != 0 {
            String::from_utf16_lossy(&comp[..cl as usize])
        } else {
            String::new()
        };
        let local = !host.is_empty() && domain.eq_ignore_ascii_case(&host);
        Ok((name, domain, local))
    }

    fn lsa_string(s: &'static [u8]) -> LSA_STRING {
        LSA_STRING {
            Length: s.len() as u16,
            MaximumLength: s.len() as u16,
            Buffer: s.as_ptr() as *mut u8,
        }
    }

    /// S4U logon structure with its two strings packed after it (LSA reads them from the same
    /// buffer). `kerberos` picks the Kerberos layout; both have the same shape.
    fn s4u_buffer(kerberos: bool, user: &str, domain: &str) -> Vec<u64> {
        let u: Vec<u16> = user.encode_utf16().collect();
        let d: Vec<u16> = domain.encode_utf16().collect();
        let head = std::mem::size_of::<MSV1_0_S4U_LOGON>();
        debug_assert_eq!(head, std::mem::size_of::<KERB_S4U_LOGON>());
        let total = head + (u.len() + d.len()) * 2 + 4;
        let mut buf = vec![0u64; total.div_ceil(8)];
        let base = buf.as_mut_ptr() as *mut u8;
        unsafe {
            let up = base.add(head) as *mut u16;
            std::ptr::copy_nonoverlapping(u.as_ptr(), up, u.len());
            let dp = up.add(u.len() + 1);
            std::ptr::copy_nonoverlapping(d.as_ptr(), dp, d.len());
            let us = |p: *mut u16, n: usize| LSA_UNICODE_STRING {
                Length: (n * 2) as u16,
                MaximumLength: (n * 2) as u16,
                Buffer: p,
            };
            if kerberos {
                *(base as *mut KERB_S4U_LOGON) = KERB_S4U_LOGON {
                    MessageType: KerbS4ULogon,
                    Flags: 0,
                    ClientUpn: us(up, u.len()),
                    ClientRealm: us(dp, d.len()),
                };
            } else {
                *(base as *mut MSV1_0_S4U_LOGON) = MSV1_0_S4U_LOGON {
                    MessageType: MsV1_0S4ULogon,
                    Flags: 0,
                    UserPrincipalName: us(up, u.len()),
                    DomainName: us(dp, d.len()),
                };
            }
        }
        buf
    }

    /// An S4U token for the account, with `extra_group` (the desktop session's logon SID) added.
    fn s4u_logon(sid: &Sid, extra_group: &mut [u8]) -> io::Result<Owned> {
        s4u_logon_with(
            sid,
            extra_group,
            None,
            SECURITY_LOGON_TYPE::Batch,
            b"MyDM Ask IT",
        )
    }

    /// Two groups for `LsaLogonUser`, laid out as `TOKEN_GROUPS` with room for a second entry.
    #[repr(C)]
    struct TwoGroups {
        count: u32,
        groups: [SID_AND_ATTRIBUTES; 2],
    }

    /// An S4U token for the account with the session's logon SID and, with `admins`, the local
    /// Administrators group added to that one token (no group membership changes).
    fn s4u_logon_with(
        sid: &Sid,
        extra_group: &mut [u8],
        admins: Option<&Sid>,
        kind: SECURITY_LOGON_TYPE,
        origin_name: &'static [u8],
    ) -> io::Result<Owned> {
        let (name, domain, local) = account(sid)?;
        let mut lsa: HANDLE = null_mut();
        let mut mode = 0u32;
        let proc_name = lsa_string(b"MyDM");
        let st = unsafe { LsaRegisterLogonProcess(&proc_name, &mut lsa, &mut mode) };
        if !NT_SUCCESS(st) {
            return Err(nt("LsaRegisterLogonProcess", st));
        }
        struct Lsa(HANDLE);
        impl Drop for Lsa {
            fn drop(&mut self) {
                unsafe { LsaDeregisterLogonProcess(self.0) };
            }
        }
        let lsa = Lsa(lsa);
        let pkg_name = if local {
            lsa_string(b"MICROSOFT_AUTHENTICATION_PACKAGE_V1_0")
        } else {
            lsa_string(b"Kerberos")
        };
        let mut pkg = 0u32;
        let st = unsafe { LsaLookupAuthenticationPackage(lsa.0, &pkg_name, &mut pkg) };
        if !NT_SUCCESS(st) {
            return Err(nt("LsaLookupAuthenticationPackage", st));
        }
        let auth = if local {
            s4u_buffer(false, &name, &domain)
        } else {
            // Kerberos S4U takes the user name and the domain (realm).
            s4u_buffer(true, &name, &domain)
        };
        let logon = SID_AND_ATTRIBUTES {
            Sid: extra_group.as_mut_ptr() as PSID,
            Attributes: (SE_GROUP_ENABLED
                | SE_GROUP_ENABLED_BY_DEFAULT
                | SE_GROUP_MANDATORY
                | SE_GROUP_LOGON_ID) as u32,
        };
        let groups = TwoGroups {
            count: if admins.is_some() { 2 } else { 1 },
            groups: [
                logon,
                SID_AND_ATTRIBUTES {
                    Sid: admins.map(|a| a.0).unwrap_or(null_mut()),
                    Attributes: (SE_GROUP_ENABLED
                        | SE_GROUP_ENABLED_BY_DEFAULT
                        | SE_GROUP_MANDATORY
                        | SE_GROUP_OWNER) as u32,
                },
            ],
        };
        let mut source: TOKEN_SOURCE = unsafe { std::mem::zeroed() };
        for (i, b) in b"MyDM\0\0\0\0".iter().enumerate() {
            source.SourceName[i] = *b as _;
        }
        unsafe { AllocateLocallyUniqueId(&mut source.SourceIdentifier) };
        let origin = lsa_string(origin_name);
        let mut profile: *mut c_void = null_mut();
        let mut profile_len = 0u32;
        let mut logon_id: LUID = unsafe { std::mem::zeroed() };
        let mut token: HANDLE = null_mut();
        let mut quotas: QUOTA_LIMITS = unsafe { std::mem::zeroed() };
        let mut sub = 0i32;
        let st = unsafe {
            LsaLogonUser(
                lsa.0,
                &origin,
                // S4U logons are batch logons (Administrators hold that right).
                kind,
                pkg,
                auth.as_ptr() as *const c_void,
                (auth.len() * 8) as u32,
                &groups as *const TwoGroups as *const TOKEN_GROUPS,
                &source,
                &mut profile,
                &mut profile_len,
                &mut logon_id,
                &mut token,
                &mut quotas,
                &mut sub,
            )
        };
        if !profile.is_null() {
            unsafe { LsaFreeReturnBuffer(profile) };
        }
        if !NT_SUCCESS(st) {
            return Err(nt("LsaLogonUser (S4U)", st));
        }
        Ok(Owned(token))
    }

    /// Start `argv` as the account `user_sid`, elevated, on the desktop of `session`. The
    /// account must already be an administrator (the agent's grant) and signed in to `session`.
    pub fn start_elevated(
        user_sid: &str,
        session: u32,
        argv: &[String],
        cwd: Option<&str>,
    ) -> io::Result<u32> {
        let program = argv
            .first()
            .filter(|p| is_local_path(p))
            .ok_or_else(|| io::Error::other("not a local program path"))?;
        let sid = Sid::parse(user_sid)?;
        let mut logon_sid = session_logon_sid(session, &sid)?;
        let token = s4u_logon(&sid, &mut logon_sid)?;
        // The token must be this user's; an administrator's S4U token may come back filtered,
        // in which case its linked token is the full one (SYSTEM gets it as a primary token).
        if !token_user_is(token.0, &sid)? {
            return Err(io::Error::other(
                "the logon returned another account's token",
            ));
        }
        let full = if elevated(token.0)? {
            token
        } else {
            let b = info(token.0, TokenLinkedToken).map_err(|e| {
                io::Error::other(format!("not an administrator yet (no full token): {e}"))
            })?;
            let linked = Owned(unsafe { (*(b.as_ptr() as *const TOKEN_LINKED_TOKEN)).LinkedToken });
            if !elevated(linked.0)? || !token_user_is(linked.0, &sid)? {
                return Err(io::Error::other("the account's token isn't elevated"));
            }
            linked
        };
        let mut primary: HANDLE = null_mut();
        if unsafe {
            DuplicateTokenEx(
                full.0,
                TOKEN_ALL_ACCESS,
                null(),
                SecurityImpersonation,
                TokenPrimary,
                &mut primary,
            )
        } == 0
        {
            return Err(last("DuplicateTokenEx"));
        }
        let primary = Owned(primary);
        let mut s = session;
        if unsafe {
            SetTokenInformation(
                primary.0,
                TokenSessionId,
                &mut s as *mut u32 as *mut c_void,
                4,
            )
        } == 0
        {
            return Err(last("SetTokenInformation (session)"));
        }
        let mut env: *mut c_void = null_mut();
        if unsafe { CreateEnvironmentBlock(&mut env, primary.0, 0) } == 0 {
            return Err(last("CreateEnvironmentBlock"));
        }
        struct Env(*mut c_void);
        impl Drop for Env {
            fn drop(&mut self) {
                unsafe { DestroyEnvironmentBlock(self.0) };
            }
        }
        let env = Env(env);
        let app = wide(program);
        let mut cmd = wide(&command_line(argv));
        let dir = cwd.map(String::from).or_else(|| {
            program.rsplit_once('\\').map(|(d, _)| {
                if d.len() == 2 {
                    format!("{d}\\")
                } else {
                    d.to_string()
                }
            })
        });
        let dir_w = dir.as_deref().map(wide);
        let mut desktop = wide("winsta0\\default");
        let mut si: STARTUPINFOW = unsafe { std::mem::zeroed() };
        si.cb = std::mem::size_of::<STARTUPINFOW>() as u32;
        si.lpDesktop = desktop.as_mut_ptr();
        let mut pi: PROCESS_INFORMATION = unsafe { std::mem::zeroed() };
        if unsafe {
            CreateProcessAsUserW(
                primary.0,
                app.as_ptr(),
                cmd.as_mut_ptr(),
                null(),
                null(),
                0,
                CREATE_UNICODE_ENVIRONMENT | CREATE_NEW_CONSOLE,
                env.0,
                dir_w.as_ref().map(|d| d.as_ptr()).unwrap_or(null()),
                &si,
                &mut pi,
            )
        } == 0
        {
            let code = unsafe { GetLastError() };
            return Err(io::Error::other(format!(
                "CreateProcessAsUserW: {}",
                io::Error::from_raw_os_error(code as i32)
            )));
        }
        unsafe {
            CloseHandle(pi.hThread);
            CloseHandle(pi.hProcess);
        }
        Ok(pi.dwProcessId)
    }

    /// `windows.app_elevation@1` (docs/design/app-elevation.md): start `program` as the account
    /// `user_sid` on the desktop of `session` with an administrator token, although the account
    /// is a standard user. The local Administrators group is added to this one token only; the
    /// privileges but changing folders and loading drivers are taken out; the program may start
    /// no child programs; it gets no arguments and only the environment `keep_env` allows; it is
    /// started as a debugger would and let go at once, so MyDM's own redirect of that path
    /// doesn't send it back to the launcher. Called only after crate::app_elevation's checks.
    pub fn start_as_admin(user_sid: &str, session: u32, program: &str) -> io::Result<u32> {
        use windows_sys::Win32::Security::{
            AdjustTokenPrivileges, LookupPrivilegeNameW, TokenPrivileges, LUID_AND_ATTRIBUTES,
            SE_PRIVILEGE_REMOVED, TOKEN_PRIVILEGES,
        };
        use windows_sys::Win32::System::Diagnostics::Debug::{
            DebugActiveProcessStop, DebugSetProcessKillOnExit,
        };
        use windows_sys::Win32::System::Threading::{
            DeleteProcThreadAttributeList, InitializeProcThreadAttributeList,
            UpdateProcThreadAttribute, DEBUG_ONLY_THIS_PROCESS, EXTENDED_STARTUPINFO_PRESENT,
            LPPROC_THREAD_ATTRIBUTE_LIST, STARTUPINFOEXW,
        };
        const CHILD_PROCESS_POLICY: usize = 0x0002_000E;
        const CHILD_PROCESS_RESTRICTED: u32 = 1;

        if !is_local_path(program) {
            return Err(io::Error::other("not a local program path"));
        }
        let sid = Sid::parse(user_sid)?;
        let admins = Sid::parse("S-1-5-32-544")?;
        let mut logon_sid = session_logon_sid(session, &sid)?;
        // Batch first, as Administrators hold that right; a network logon where the policy
        // refuses batch logons.
        let token = s4u_logon_with(
            &sid,
            &mut logon_sid,
            Some(&admins),
            SECURITY_LOGON_TYPE::Batch,
            b"MyDM app elevation",
        )
        .or_else(|_| {
            s4u_logon_with(
                &sid,
                &mut logon_sid,
                Some(&admins),
                SECURITY_LOGON_TYPE::Network,
                b"MyDM app elevation",
            )
        })?;
        if !token_user_is(token.0, &sid)? {
            return Err(io::Error::other(
                "the logon returned another account's token",
            ));
        }
        let full = if elevated(token.0)? {
            token
        } else {
            let b = info(token.0, TokenLinkedToken)
                .map_err(|e| io::Error::other(format!("no administrator token: {e}")))?;
            let linked = Owned(unsafe { (*(b.as_ptr() as *const TOKEN_LINKED_TOKEN)).LinkedToken });
            if !elevated(linked.0)? || !token_user_is(linked.0, &sid)? {
                return Err(io::Error::other("the token isn't elevated"));
            }
            linked
        };
        let mut primary: HANDLE = null_mut();
        if unsafe {
            DuplicateTokenEx(
                full.0,
                TOKEN_ALL_ACCESS,
                null(),
                SecurityImpersonation,
                TokenPrimary,
                &mut primary,
            )
        } == 0
        {
            return Err(last("DuplicateTokenEx"));
        }
        let primary = Owned(primary);
        let mut s = session;
        if unsafe {
            SetTokenInformation(
                primary.0,
                TokenSessionId,
                &mut s as *mut u32 as *mut c_void,
                4,
            )
        } == 0
        {
            return Err(last("SetTokenInformation (session)"));
        }
        // Fewer privileges: all but the kept ones are removed from the token.
        let mut b = info(primary.0, TokenPrivileges)?;
        let tp = b.as_mut_ptr() as *mut TOKEN_PRIVILEGES;
        let n = unsafe { (*tp).PrivilegeCount } as usize;
        let list: &mut [LUID_AND_ATTRIBUTES] =
            unsafe { std::slice::from_raw_parts_mut((*tp).Privileges.as_mut_ptr(), n) };
        for p in list.iter_mut() {
            let mut name = [0u16; 128];
            let mut len = name.len() as u32;
            let named =
                unsafe { LookupPrivilegeNameW(null(), &p.Luid, name.as_mut_ptr(), &mut len) } != 0;
            let name = String::from_utf16_lossy(&name[..len as usize]);
            if !(named && mdm_core::app_elevation::KEPT_PRIVILEGES.contains(&name.as_str())) {
                p.Attributes = SE_PRIVILEGE_REMOVED;
            }
        }
        if unsafe { AdjustTokenPrivileges(primary.0, 0, tp, 0, null_mut(), null_mut()) } == 0 {
            return Err(last("AdjustTokenPrivileges"));
        }
        let env = short_environment(primary.0)?;
        // No child programs.
        let mut size = 0usize;
        unsafe { InitializeProcThreadAttributeList(null_mut(), 1, 0, &mut size) };
        let mut attr_buf = vec![0u64; size.div_ceil(8)];
        let attrs = attr_buf.as_mut_ptr() as LPPROC_THREAD_ATTRIBUTE_LIST;
        if unsafe { InitializeProcThreadAttributeList(attrs, 1, 0, &mut size) } == 0 {
            return Err(last("InitializeProcThreadAttributeList"));
        }
        struct Attrs(LPPROC_THREAD_ATTRIBUTE_LIST);
        impl Drop for Attrs {
            fn drop(&mut self) {
                unsafe { DeleteProcThreadAttributeList(self.0) };
            }
        }
        let attrs = Attrs(attrs);
        let policy: u32 = CHILD_PROCESS_RESTRICTED;
        if unsafe {
            UpdateProcThreadAttribute(
                attrs.0,
                0,
                CHILD_PROCESS_POLICY,
                &policy as *const u32 as *const c_void,
                4,
                null_mut(),
                null(),
            )
        } == 0
        {
            return Err(last("UpdateProcThreadAttribute (child programs)"));
        }
        let app = wide(program);
        let mut cmd = wide(&quote_arg(program));
        let dir = program.rsplit_once('\\').map(|(d, _)| {
            if d.len() == 2 {
                format!("{d}\\")
            } else {
                d.to_string()
            }
        });
        let dir_w = dir.as_deref().map(wide);
        let mut desktop = wide("winsta0\\default");
        let mut si: STARTUPINFOEXW = unsafe { std::mem::zeroed() };
        si.StartupInfo.cb = std::mem::size_of::<STARTUPINFOEXW>() as u32;
        si.StartupInfo.lpDesktop = desktop.as_mut_ptr();
        si.lpAttributeList = attrs.0;
        let mut pi: PROCESS_INFORMATION = unsafe { std::mem::zeroed() };
        if unsafe {
            CreateProcessAsUserW(
                primary.0,
                app.as_ptr(),
                cmd.as_mut_ptr(),
                null(),
                null(),
                0,
                CREATE_UNICODE_ENVIRONMENT | EXTENDED_STARTUPINFO_PRESENT | DEBUG_ONLY_THIS_PROCESS,
                env.as_ptr() as *const c_void,
                dir_w.as_ref().map(|d| d.as_ptr()).unwrap_or(null()),
                &si.StartupInfo,
                &mut pi,
            )
        } == 0
        {
            return Err(last("CreateProcessAsUserW"));
        }
        // Let go of it at once: it runs on as a normal program.
        unsafe {
            DebugSetProcessKillOnExit(0);
            DebugActiveProcessStop(pi.dwProcessId);
            CloseHandle(pi.hThread);
            CloseHandle(pi.hProcess);
        }
        Ok(pi.dwProcessId)
    }

    /// The environment block for an elevated app: the account's own profile folders and the
    /// computer's variables, filtered by `keep_env`, with the computer's `Path` (never the
    /// person's own).
    fn short_environment(token: HANDLE) -> io::Result<Vec<u16>> {
        let mut env: *mut c_void = null_mut();
        if unsafe { CreateEnvironmentBlock(&mut env, token, 0) } == 0 {
            return Err(last("CreateEnvironmentBlock"));
        }
        let mut vars: Vec<String> = vec![];
        unsafe {
            let mut p = env as *const u16;
            loop {
                let mut n = 0;
                while *p.add(n) != 0 {
                    n += 1;
                }
                if n == 0 {
                    break;
                }
                vars.push(String::from_utf16_lossy(std::slice::from_raw_parts(p, n)));
                p = p.add(n + 1);
            }
            DestroyEnvironmentBlock(env);
        }
        let machine_path = machine_path();
        let mut out: Vec<u16> = vec![];
        for v in vars {
            let Some((name, value)) = v.split_once('=').filter(|(n, _)| !n.is_empty()) else {
                continue;
            };
            if !mdm_core::app_elevation::keep_env(name) {
                continue;
            }
            let value = if name.eq_ignore_ascii_case("Path") {
                match &machine_path {
                    Some(p) => p.clone(),
                    None => continue,
                }
            } else {
                value.to_string()
            };
            out.extend(format!("{name}={value}").encode_utf16());
            out.push(0);
        }
        out.push(0);
        Ok(out)
    }

    /// The computer's own `Path`, with its variables expanded.
    fn machine_path() -> Option<String> {
        use windows_sys::Win32::System::Environment::ExpandEnvironmentStringsW;
        use windows_sys::Win32::System::Registry::{
            RegGetValueW, HKEY_LOCAL_MACHINE, RRF_NOEXPAND, RRF_RT_REG_EXPAND_SZ, RRF_RT_REG_SZ,
        };
        let key = wide(r"SYSTEM\CurrentControlSet\Control\Session Manager\Environment");
        let name = wide("Path");
        let mut buf = vec![0u16; 32 * 1024];
        let mut size = (buf.len() * 2) as u32;
        let e = unsafe {
            RegGetValueW(
                HKEY_LOCAL_MACHINE,
                key.as_ptr(),
                name.as_ptr(),
                RRF_RT_REG_SZ | RRF_RT_REG_EXPAND_SZ | RRF_NOEXPAND,
                null_mut(),
                buf.as_mut_ptr() as *mut c_void,
                &mut size,
            )
        };
        if e != 0 {
            return None;
        }
        let mut out = vec![0u16; 32 * 1024];
        let n =
            unsafe { ExpandEnvironmentStringsW(buf.as_ptr(), out.as_mut_ptr(), out.len() as u32) }
                as usize;
        if n == 0 || n > out.len() {
            return None;
        }
        Some(String::from_utf16_lossy(&out[..n - 1]))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn utf16(s: &str) -> Vec<u8> {
        s.encode_utf16()
            .chain(Some(0))
            .flat_map(|u| u.to_le_bytes())
            .collect()
    }

    #[test]
    fn consent_arguments() {
        assert_eq!(
            parse_consent_args("consent.exe 1234 344 000001F2A3B4C5D0"),
            Some((1234, 344, 0x1F2A3B4C5D0))
        );
        assert_eq!(
            parse_consent_args(r#""C:\WINDOWS\system32\consent.exe" 99 512 0x7ffe0000"#),
            Some((99, 512, 0x7ffe0000))
        );
        // Lengths are capped; nonsense refused.
        assert_eq!(
            parse_consent_args("consent.exe 5 999999999 000000000000ABCD").map(|x| x.1),
            Some(MAX_BLOCK)
        );
        assert_eq!(parse_consent_args("consent.exe"), None);
        assert_eq!(parse_consent_args("consent.exe a b c"), None);
        assert_eq!(
            parse_consent_args("consent.exe 0 10 000000000000ABCD"),
            None
        );
    }

    #[test]
    fn program_from_an_elevation_request() {
        // A block as AppInfo keeps it: binary header, the program, its command line, other text.
        let mut b = vec![0x58, 0x01, 0, 0, 1, 0, 0, 0, 0xff, 0xff, 0, 0];
        b.extend(utf16(r"C:\Users\ann\Downloads\setup tool.exe"));
        b.extend([7, 0, 0, 0]);
        b.extend(utf16(
            r#""C:\Users\ann\Downloads\setup tool.exe" /S /D="C:\Program Files\Tool" -x"#,
        ));
        b.extend(utf16("Setup Tool"));
        assert_eq!(
            program_from_block(&b).unwrap(),
            vec![
                r"C:\Users\ann\Downloads\setup tool.exe".to_string(),
                "/S".into(),
                r"/D=C:\Program Files\Tool".into(),
                "-x".into()
            ]
        );
        // No command line: the program alone.
        let mut b = vec![1, 0, 0, 0];
        b.extend(utf16(r"C:\Windows\System32\mmc.exe"));
        assert_eq!(
            program_from_block(&b).unwrap(),
            vec![r"C:\Windows\System32\mmc.exe".to_string()]
        );
        // A command line naming another program is not taken.
        let mut b = vec![];
        b.extend(utf16(r"C:\a\tool.exe"));
        b.extend(utf16(r"C:\b\other.exe /tool.exe"));
        assert_eq!(
            program_from_block(&b).unwrap(),
            vec![r"C:\a\tool.exe".to_string()]
        );
        // UNC paths and COM requests name nothing the agent starts.
        assert_eq!(program_from_block(&utf16(r"\\server\share\x.exe")), None);
        assert_eq!(
            program_from_block(&utf16("Elevation:Administrator!new:{guid}")),
            None
        );
    }

    #[test]
    fn command_lines_round_trip() {
        assert_eq!(
            split_command_line(r#""C:\Program Files\x.exe" a "b c" d\"e "f\\" g\\h"#),
            vec![
                r"C:\Program Files\x.exe",
                "a",
                "b c",
                "d\"e",
                "f\\",
                r"g\\h"
            ]
        );
        assert_eq!(split_command_line(r"C:\x.exe"), vec![r"C:\x.exe"]);
        assert_eq!(split_command_line(""), Vec::<String>::new());
        for args in [
            vec![
                r"C:\Program Files\App\x.exe",
                "plain",
                "two words",
                r#"q"uote"#,
            ],
            vec![r"C:\x.exe", r"trailing\", r#"both \" and space "#, ""],
        ] {
            let argv: Vec<String> = args.iter().map(|s| s.to_string()).collect();
            assert_eq!(split_command_line(&command_line(&argv)), argv);
        }
    }

    #[test]
    fn local_paths_only() {
        assert!(is_local_path(r"C:\Windows\notepad.exe"));
        assert!(!is_local_path(r"\\srv\x.exe"));
        assert!(!is_local_path(r"\\?\C:\x.exe"));
        assert!(!is_local_path("notepad.exe"));
        assert!(!is_local_path("C:x.exe"));
        assert!(!is_local_path("C:\\a\"b.exe"));
    }
}
