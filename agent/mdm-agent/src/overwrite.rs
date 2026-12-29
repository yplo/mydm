// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! What Windows' own reset leaves behind when a computer is erased (docs/contracts/v1.md §53,
//! docs/design/erase-windows-and-linux-devices.md "What the reset leaves"). Security path: it
//! erases disks.
//!
//! The remote reset deletes the files on C: and formats the other partitions, but overwrites
//! nothing: most of the old data can be recovered from a hard disk (measured on 19 Dec 2026).
//! So before it starts, [`stage`] puts a script where Windows' recovery runs it at the end of a
//! reset (`C:\Recovery\OEM`). The script registers this program as a one-time service in the
//! fresh Windows, and the service overwrites all empty space on the internal drives, then removes
//! itself. Microsoft allows such a script five minutes, so the long work can't run in it.

use crate::sys::Sys;
use anyhow::{bail, Context, Result};
use serde::Deserialize;
use std::io::Write as _;
use std::path::Path;

const OEM: &str = r"C:\Recovery\OEM";
const OURS: &str = r"C:\Recovery\OEM\MyDM";
const CONFIG: &str = r"C:\Recovery\OEM\ResetConfig.xml";
/// The manufacturer's file as it was, put back at the end.
const CONFIG_BEFORE: &str = r"C:\Recovery\OEM\MyDM\ResetConfig.before.xml";
pub const SERVICE: &str = "MyDMErase";
/// The service's command line: `mydm-erase.exe finish-erase`.
pub const COMMAND: &str = "finish-erase";
const PHASE: &str = "FactoryReset_AfterImageApply";

/// Ways an internal drive is connected. Anything else (USB, network storage, disk image files,
/// what a later Windows adds) is left alone.
const INTERNAL: [&str; 11] = [
    "ATA", "SATA", "NVMe", "RAID", "SAS", "SCSI", "MMC", "UFS", "Spaces", "SCM", "SSA",
];
#[derive(Debug, Clone, PartialEq, Eq, Deserialize)]
struct Volume {
    #[serde(default)]
    letter: String,
    #[serde(default)]
    bus: String,
}

impl Volume {
    /// The volume's root, when it is on an internal drive and has a letter.
    fn root(&self) -> Option<String> {
        let internal = INTERNAL.iter().any(|b| b.eq_ignore_ascii_case(&self.bus));
        let letter = self.letter.len() == 1 && self.letter.bytes().all(|c| c.is_ascii_alphabetic());
        (internal && letter).then(|| format!("{}:\\", self.letter))
    }
}

const LIST: &str = "$ErrorActionPreference = 'Stop'; $b = @{}; \
    Get-Disk | ForEach-Object { $b[[int]$_.Number] = \"$($_.BusType)\" }; \
    ConvertTo-Json -Compress -InputObject @(Get-Partition | ForEach-Object { [pscustomobject]@{ \
    letter = \"$($_.DriveLetter)\".Trim([char]0); bus = $b[[int]$_.DiskNumber] } })";

/// The roots of the volumes on internal drives.
#[cfg_attr(not(windows), allow(dead_code))]
fn volumes(sys: &dyn Sys) -> Result<Vec<String>> {
    let o = sys.run(
        "powershell.exe",
        &["-NoProfile", "-NonInteractive", "-Command", LIST],
    )?;
    if !o.ok() {
        bail!("listing the drives: {}", o.text());
    }
    let all: Vec<Volume> =
        serde_json::from_str(o.stdout.trim()).context("reading the list of drives")?;
    let roots: Vec<String> = all.iter().filter_map(Volume::root).collect();
    if roots.is_empty() {
        bail!("no internal drive in the list");
    }
    Ok(roots)
}

/// Right before the reset. An error means the reset must not start: what it leaves behind would
/// stay. Nothing changes on the computer until a reset runs.
pub fn stage(sys: &dyn Sys) -> Result<()> {
    let exe = std::fs::read(std::env::current_exe()?).context("reading this program")?;
    hook(sys, &exe)
}

fn hook(sys: &dyn Sys, exe: &[u8]) -> Result<()> {
    sys.write(Path::new(&format!(r"{OURS}\mydm-erase.exe")), exe, 0o600)?;
    // Recovery runs what is in here as the system: nobody but administrators may change it, also
    // where a user made `C:\Recovery` before us.
    for dir in [OEM, OURS] {
        let o = sys.run(
            "icacls.exe",
            &[
                dir,
                "/inheritance:r",
                "/grant:r",
                "*S-1-5-18:(OI)(CI)F",
                "*S-1-5-32-544:(OI)(CI)F",
            ],
        )?;
        if !o.ok() {
            bail!("closing {dir} to others: {}", o.text());
        }
    }
    let before = match sys.read(Path::new(CONFIG_BEFORE))? {
        // Staged before: the file in place is ours.
        Some(b) => Some(b),
        None => sys
            .read(Path::new(CONFIG))?
            .filter(|b| !String::from_utf8_lossy(b).contains(r"MyDM\finish.cmd")),
    };
    let text = before
        .as_deref()
        .map(|b| String::from_utf8_lossy(b).into_owned());
    let (config, theirs) = reset_config(text.as_deref());
    if let Some(b) = &before {
        sys.write(Path::new(CONFIG_BEFORE), b, 0o600)?;
    }
    sys.write(
        Path::new(&format!(r"{OURS}\finish.cmd")),
        finish_cmd(theirs.as_deref()).as_bytes(),
        0o600,
    )?;
    sys.write(Path::new(CONFIG), config.as_bytes(), 0o600)?;
    Ok(())
}

/// `ResetConfig.xml` with our script at the end of "Remove everything", and the manufacturer's
/// own script of that moment, which ours calls first.
fn reset_config(before: Option<&str>) -> (String, Option<String>) {
    let run = format!(
        "  <Run Phase=\"{PHASE}\">\r\n    <Path>MyDM\\finish.cmd</Path>\r\n    <Duration>2</Duration>\r\n  </Run>\r\n"
    );
    let fresh =
        || format!("<?xml version=\"1.0\" encoding=\"utf-8\"?>\r\n<Reset>\r\n{run}</Reset>\r\n");
    let Some(t) = before.map(|t| t.trim_start_matches('\u{feff}')) else {
        return (fresh(), None);
    };
    let Some(end) = t.rfind("</Reset>") else {
        return (fresh(), None);
    };
    // The manufacturer's element for the same moment, if there is one.
    let theirs = t.find(PHASE).and_then(|at| {
        let from = t[..at].rfind("<Run")?;
        let to = at + t[at..].find("</Run>")? + "</Run>".len();
        Some((from, to))
    });
    let Some((from, to)) = theirs else {
        return (format!("{}{run}{}", &t[..end], &t[end..]), None);
    };
    let value = |tag: &str| {
        let s = &t[from..to];
        let a = s.find(&format!("<{tag}>"))? + tag.len() + 2;
        let b = a + s[a..].find(&format!("</{tag}>"))?;
        Some(s[a..b].trim().replace("&amp;", "&")).filter(|v| !v.is_empty())
    };
    let call = value("Path").map(|p| {
        format!(
            "call \"%~dp0..\\{}\" {}",
            p.trim_start_matches('\\'),
            value("Param").unwrap_or_default()
        )
        .trim_end()
        .to_string()
    });
    (format!("{}{}{}", &t[..from], run.trim(), &t[to..]), call)
}

/// Runs in Windows' recovery environment, which has no PowerShell, once the fresh Windows is in
/// place and before its first start. Windows ignores a failure here, so the steps are few.
fn finish_cmd(theirs: Option<&str>) -> String {
    let theirs = theirs.map(|c| format!("{c}\r\n")).unwrap_or_default();
    format!(
        "@echo off\r\n\
rem MyDM: overwrite the empty space once the fresh Windows runs\r\n\
{theirs}\
for /F \"tokens=1,2,3 delims= \" %%A in ('reg query \"HKLM\\SOFTWARE\\Microsoft\\RecoveryEnvironment\" /v TargetOS') do set TARGETOS=%%C\r\n\
copy /y \"%~dp0mydm-erase.exe\" \"%TARGETOS%\\mydm-erase.exe\"\r\n\
reg load HKLM\\MyDMErase \"%TARGETOS%\\System32\\config\\SYSTEM\"\r\n\
set KEY=HKLM\\MyDMErase\\ControlSet001\\Services\\{SERVICE}\r\n\
reg add %KEY% /f /v Type /t REG_DWORD /d 16\r\n\
reg add %KEY% /f /v Start /t REG_DWORD /d 2\r\n\
reg add %KEY% /f /v ErrorControl /t REG_DWORD /d 1\r\n\
reg add %KEY% /f /v ObjectName /t REG_SZ /d LocalSystem\r\n\
reg add %KEY% /f /v DisplayName /t REG_SZ /d \"MyDM: finishing the erase\"\r\n\
reg add %KEY% /f /v ImagePath /t REG_EXPAND_SZ /d \"%%SystemRoot%%\\mydm-erase.exe {COMMAND}\"\r\n\
reg unload HKLM\\MyDMErase\r\n\
exit /b 0\r\n"
    )
}

/// The reset didn't happen after all, or it is done: our files go, the manufacturer's come back.
pub fn unhook(sys: &dyn Sys) {
    let config = Path::new(CONFIG);
    match sys.read(Path::new(CONFIG_BEFORE)) {
        Ok(Some(b)) => {
            let _ = sys.write(config, &b, 0o600);
        }
        _ => {
            let ours = sys
                .read_string(config)
                .ok()
                .flatten()
                .is_some_and(|t| t.contains(r"MyDM\finish.cmd"));
            if ours {
                let _ = sys.remove(config);
            }
        }
    }
    for f in ["mydm-erase.exe", "finish.cmd", "ResetConfig.before.xml"] {
        let p = format!(r"{OURS}\{f}");
        if sys.exists(Path::new(&p)) {
            let _ = sys.remove(Path::new(&p));
        }
    }
}

/// Left free while the bulk is written, so Windows' first start isn't disturbed for long.
const TAIL: u64 = 2 << 30;
const FILE: u64 = 1 << 30;
const BLOCK: usize = 4 << 20;
/// Our folder in the root of a volume; what an interrupted pass left is removed first.
const DIR: &str = "mydm-erase.tmp";
/// In there: overwritten space for what [`Disk::never_written`] moves.
const SPARE: &str = "spare";
/// Small enough to live inside NTFS' file table instead of on clusters of its own.
const SMALL: usize = 600;

fn full(e: &std::io::Error) -> bool {
    e.kind() == std::io::ErrorKind::StorageFull
}

/// What only the operating system knows about the volume being filled.
pub trait Disk {
    /// Bytes ordinary files can still take.
    fn free(&mut self) -> std::io::Result<u64>;
    /// Whether deleted entries of the file table may still hold old small files; asked every
    /// thousand small files written.
    fn more_records(&mut self) -> bool;
    /// Let `file` use the space the system keeps back under this number (1 to 3); false when
    /// there is none.
    fn reserve(&mut self, file: &std::fs::File, id: i32) -> bool;
    /// No space is left. Give back the clusters that files hold but never wrote, so that the next
    /// writes reach them. `spare` was filled with random data and may be used up for that.
    fn never_written(&mut self, spare: &Path);
}

/// What a fill did.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Filled {
    pub written: u64,
    /// Empty space that was still there when nothing more could be written: it was never
    /// overwritten (docs/design/erase-windows-and-linux-devices.md "What the reset leaves").
    pub left: u64,
}

/// Fill all empty space under `root` with random data once and free it again.
pub fn fill(root: &Path, disk: &mut dyn Disk) -> std::io::Result<Filled> {
    let dir = root.join(DIR);
    let clean = || match std::fs::remove_dir_all(&dir) {
        Err(e) if e.kind() != std::io::ErrorKind::NotFound => Err(e),
        _ => Ok(()),
    };
    clean()?;
    std::fs::create_dir(&dir)?;
    let r = passes(&dir, disk);
    // Whatever happened, the space is given back.
    clean()?;
    r
}

/// Random data until nothing fits any more; returns the bytes written.
fn to_the_end(
    f: &mut std::fs::File,
    rng: &mut impl rand::RngCore,
    block: &mut [u8],
) -> std::io::Result<u64> {
    let (mut len, mut written) = (block.len(), 0);
    while len >= 512 {
        rng.fill_bytes(&mut block[..len]);
        match f.write(&block[..len]) {
            Ok(0) => len /= 2,
            Ok(w) => written += w as u64,
            Err(e) if full(&e) => len /= 2,
            Err(e) => return Err(e),
        }
    }
    Ok(written)
}

fn passes(dir: &Path, disk: &mut dyn Disk) -> std::io::Result<Filled> {
    use rand::{rngs::StdRng, RngCore, SeedableRng};
    let mut rng = StdRng::from_entropy();
    let mut block = vec![0u8; BLOCK];
    let mut random = |name: &str, size: u64| -> std::io::Result<u64> {
        let mut f = std::fs::File::create(dir.join(name))?;
        let mut todo = size;
        while todo > 0 {
            let len = todo.min(BLOCK as u64) as usize;
            rng.fill_bytes(&mut block[..len]);
            match f.write_all(&block[..len]) {
                Ok(()) => todo -= len as u64,
                // Something else took the space meanwhile.
                Err(e) if full(&e) => break,
                Err(e) => return Err(e),
            }
        }
        // Really on the disk: Windows drops what is only in memory when the file is deleted.
        f.sync_all()?;
        Ok(size - todo)
    };
    let mut written = random(SPARE, (disk.free()? / 2).min(FILE))?;
    // The bulk, all but the last gigabytes.
    let mut n = 0u32;
    loop {
        let left = disk.free()?.saturating_sub(TAIL).min(FILE);
        if left < BLOCK as u64 {
            break;
        }
        n += 1;
        written += random(&n.to_string(), left)?;
    }

    // Deleted entries of the file table, which hold small files and the names of all others.
    let small = dir.join("small");
    let mut made = 0u32;
    'records: while disk.more_records() {
        let d = small.join(format!("{}", made / 1000));
        std::fs::create_dir_all(&d)?;
        for _ in 0..1000 {
            rng.fill_bytes(&mut block[..SMALL]);
            match std::fs::write(d.join(format!("{:016x}", rng.next_u64())), &block[..SMALL]) {
                Ok(()) => written += SMALL as u64,
                Err(e) if full(&e) => break 'records,
                Err(e) => return Err(e),
            }
            made += 1;
        }
    }

    // The rest, to the last cluster, and then what the system keeps back for itself (Windows
    // holds several gigabytes for its updates, which ordinary files never get).
    let mut last = vec![];
    for id in 0..=3 {
        let mut f = std::fs::File::create(dir.join(format!("last{id}")))?;
        if id == 0 || disk.reserve(&f, id) {
            written += to_the_end(&mut f, &mut rng, &mut block)?;
            last.push(f);
        }
    }
    for f in &last {
        synced(f)?;
    }
    // Everything free is overwritten now: what files give back is the last old data.
    disk.never_written(&dir.join(SPARE));
    for f in &mut last {
        written += to_the_end(f, &mut rng, &mut block)?;
    }
    for f in &last {
        synced(f)?;
    }
    // Whatever ordinary files still can't take was never written: say so, never "all".
    let left = disk.free()?;
    Ok(Filled { written, left })
}

fn synced(f: &std::fs::File) -> std::io::Result<()> {
    match f.sync_all() {
        Err(e) if !full(&e) => Err(e),
        _ => Ok(()),
    }
}

#[cfg(windows)]
pub use win::run_as_service;

#[cfg(windows)]
mod win {
    use super::*;
    use std::ffi::OsString;
    use std::os::windows::fs::{MetadataExt, OpenOptionsExt};
    use std::os::windows::io::AsRawHandle;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::time::Duration;
    use windows_service::service::{
        ServiceAccess, ServiceControl, ServiceControlAccept, ServiceExitCode, ServiceState,
        ServiceStatus, ServiceType,
    };
    use windows_service::service_control_handler::{self, ServiceControlHandlerResult};
    use windows_service::service_manager::{ServiceManager, ServiceManagerAccess};
    use windows_service::{define_windows_service, service_dispatcher};
    use windows_sys::Wdk::Storage::FileSystem as wdk;
    use windows_sys::Win32::Storage::FileSystem as fs;
    use windows_sys::Win32::System::{Ioctl, Power, SystemInformation, IO};

    /// Setup restarts the fresh Windows a few times: nothing is written until it has settled.
    const SETTLE_MS: u64 = 10 * 60 * 1000;
    static STOP: AtomicBool = AtomicBool::new(false);

    define_windows_service!(ffi_service_main, service_main);

    pub fn run_as_service() -> Result<()> {
        service_dispatcher::start(SERVICE, ffi_service_main)
            .context("not started by the service manager")?;
        Ok(())
    }

    fn service_main(_args: Vec<OsString>) {
        if let Err(e) = serve() {
            tracing::error!(error = %format!("{e:#}"), "finishing the erase failed");
        }
    }

    fn serve() -> Result<()> {
        let handle = service_control_handler::register(SERVICE, |c| match c {
            ServiceControl::Stop | ServiceControl::Shutdown => {
                STOP.store(true, Ordering::SeqCst);
                ServiceControlHandlerResult::NoError
            }
            ServiceControl::Interrogate => ServiceControlHandlerResult::NoError,
            _ => ServiceControlHandlerResult::NotImplemented,
        })?;
        let status = |state, accept| ServiceStatus {
            service_type: ServiceType::OWN_PROCESS,
            current_state: state,
            controls_accepted: accept,
            exit_code: ServiceExitCode::Win32(0),
            checkpoint: 0,
            wait_hint: Duration::from_secs(10),
            process_id: None,
        };
        handle.set_service_status(status(
            ServiceState::Running,
            ServiceControlAccept::STOP | ServiceControlAccept::SHUTDOWN,
        ))?;
        // A restart in between starts over at the next start, since the service is still there.
        let r = work();
        handle.set_service_status(status(ServiceState::Stopped, ServiceControlAccept::empty()))?;
        r
    }

    fn stopping() -> bool {
        STOP.load(Ordering::SeqCst)
    }

    fn work() -> Result<()> {
        let sys = crate::sys::OsSys::new();
        if sys.run("reg.exe", &["query", KEY, "/v", FILLED])?.ok() {
            clear_page_file(&sys, false)?;
            remove_service()?;
            tracing::info!("the page file was cleared; nothing is left to do");
            return Ok(());
        }
        tracing::info!("waiting until Windows has settled");
        // SAFETY: no arguments that could be wrong.
        while unsafe { SystemInformation::GetTickCount64() } < SETTLE_MS {
            if stopping() {
                return Ok(());
            }
            std::thread::sleep(Duration::from_secs(5));
        }
        // SAFETY: as above. Nobody is at the computer: it must not go to sleep meanwhile.
        unsafe { Power::SetThreadExecutionState(Power::ES_CONTINUOUS | Power::ES_SYSTEM_REQUIRED) };
        // The space Windows keeps back for updates is free space no file of ours gets, apart
        // from what `reserve` reaches: measured on 23 Dec 2026, 2.3 GB of C: were left as they
        // were. Turned off, it is ordinary free space for the fill; turned on again afterwards.
        let reserve_off = reserved_storage(&sys, false);
        let mut failed = 0;
        let mut left = 0u64;
        for root in volumes(&sys)? {
            tracing::info!(volume = %root, "overwriting empty space");
            let mut ntfs = Ntfs {
                end: records(&root).map(|(valid, _)| valid),
                root: root.clone(),
                batches: 0,
            };
            match fill(Path::new(&root), &mut ntfs) {
                Ok(f) => {
                    left += f.left;
                    tracing::info!(volume = %root, bytes = f.written, left = f.left,
                        "empty space overwritten");
                }
                Err(_) if stopping() => return Ok(()),
                Err(e) => {
                    failed += 1;
                    tracing::error!(volume = %root, error = %e, "not overwritten");
                }
            }
            // An SSD may then clear the cells by itself.
            let _ = sys.run("defrag.exe", &[root.trim_end_matches('\\'), "/L"]);
        }
        if reserve_off {
            reserved_storage(&sys, true);
        }
        if failed > 0 {
            bail!("{failed} volumes left; tried again at the next start");
        }
        unhook(&sys);
        let _ = std::fs::remove_dir(OURS);
        let _ = std::fs::remove_dir(OEM);
        // The page file can't be written or moved while Windows runs; Windows clears it itself at
        // the next shutdown. The service stays until the start after that to turn this off again.
        clear_page_file(&sys, true)?;
        let o = sys.run(
            "reg.exe",
            &["add", KEY, "/v", FILLED, "/t", "REG_DWORD", "/d", "1", "/f"],
        )?;
        if !o.ok() {
            bail!("noting that the space is overwritten: {}", o.text());
        }
        // Up to the last clusters a file can get, every pass leaves a little; more than that
        // was held by something else, so the log never calls it complete.
        if left <= LEFT_OVER && reserve_off {
            tracing::info!("the erase is complete; the page file is cleared at the next shutdown");
        } else {
            tracing::warn!(
                left,
                reserved_storage_overwritten = reserve_off,
                "the erase is done, but not all empty space could be overwritten; the page file is cleared at the next shutdown"
            );
        }
        Ok(())
    }

    /// Less than this left over counts as everything (the last clusters a file can't take).
    const LEFT_OVER: u64 = 64 << 20;

    /// Turns Windows' reserved storage off (`on` false) or on again, through DISM. Returns
    /// whether it worked: turning it off fails while an update uses it.
    fn reserved_storage(sys: &dyn Sys, on: bool) -> bool {
        let state = if on {
            "/State:Enabled"
        } else {
            "/State:Disabled"
        };
        match sys.run(
            "dism.exe",
            &["/Online", "/Set-ReservedStorageState", state, "/Quiet"],
        ) {
            Ok(o) if o.ok() => {
                tracing::info!(on, "reserved storage set");
                true
            }
            Ok(o) => {
                tracing::warn!(on, error = %o.text(), "reserved storage could not be set");
                false
            }
            Err(e) => {
                tracing::warn!(on, error = %e, "reserved storage could not be set");
                false
            }
        }
    }

    const KEY: &str = r"HKLM\SYSTEM\CurrentControlSet\Services\MyDMErase";
    const FILLED: &str = "Filled";

    fn clear_page_file(sys: &dyn Sys, on: bool) -> Result<()> {
        let o = sys.run(
            "reg.exe",
            &[
                "add",
                r"HKLM\SYSTEM\CurrentControlSet\Control\Session Manager\Memory Management",
                "/v",
                "ClearPageFileAtShutdown",
                "/t",
                "REG_DWORD",
                "/d",
                if on { "1" } else { "0" },
                "/f",
            ],
        )?;
        if !o.ok() {
            bail!("setting how the page file is cleared: {}", o.text());
        }
        Ok(())
    }

    fn remove_service() -> Result<()> {
        ServiceManager::local_computer(None::<&str>, ServiceManagerAccess::CONNECT)?
            .open_service(SERVICE, ServiceAccess::DELETE)?
            .delete()?;
        let exe = wide(&std::env::current_exe()?.to_string_lossy());
        // SAFETY: `exe` ends with a zero and outlives the call.
        unsafe {
            fs::MoveFileExW(
                exe.as_ptr(),
                std::ptr::null(),
                fs::MOVEFILE_DELAY_UNTIL_REBOOT,
            )
        };
        Ok(())
    }

    fn wide(s: &str) -> Vec<u16> {
        s.encode_utf16().chain([0]).collect()
    }

    fn free(root: &str) -> std::io::Result<u64> {
        let mut n = 0u64;
        let r = wide(root);
        // SAFETY: `r` ends with a zero; the unused results may be null.
        let ok = unsafe {
            fs::GetDiskFreeSpaceExW(
                r.as_ptr(),
                std::ptr::null_mut(),
                std::ptr::null_mut(),
                &mut n,
            )
        };
        if ok == 0 {
            return Err(std::io::Error::last_os_error());
        }
        Ok(n)
    }

    struct Ntfs {
        root: String,
        /// Used length of the file table before the first small file.
        end: Option<u64>,
        batches: u32,
    }

    impl Disk for Ntfs {
        fn free(&mut self) -> std::io::Result<u64> {
            free(&self.root)
        }

        fn more_records(&mut self) -> bool {
            self.batches += 1;
            // Once the table grows, its free entries are used up. At most 3 million files.
            !stopping()
                && self.batches <= 3000
                && match (self.end, records(&self.root)) {
                    (Some(e), Some((now, size))) => now <= e + 1000 * size,
                    _ => false,
                }
        }

        fn reserve(&mut self, file: &std::fs::File, id: i32) -> bool {
            let mut io = IO::IO_STATUS_BLOCK::default();
            // SAFETY: the handle is open; both buffers live through the call and the length is
            // that of the number.
            let status = unsafe {
                wdk::NtSetInformationFile(
                    file.as_raw_handle(),
                    &mut io,
                    std::ptr::from_ref(&id).cast(),
                    4,
                    wdk::FileStorageReserveIdInformation,
                )
            };
            if status < 0 {
                tracing::info!(
                    id,
                    status = format!("{status:#x}"),
                    "no reserved space of this kind for us"
                );
            }
            status >= 0
        }

        fn never_written(&mut self, spare: &Path) {
            let (mut moved, mut stuck) = (0u64, 0u64);
            match self.move_unwritten(spare, &mut moved, &mut stuck) {
                Ok(()) => tracing::info!(volume = %self.root, moved, stuck,
                    "clusters that files hold but never wrote"),
                Err(e) => tracing::warn!(volume = %self.root, error = %e,
                    "clusters that files hold but never wrote are left as they are"),
            }
        }
    }

    impl Ntfs {
        /// Files in use can't be written to, but their clusters can be moved (as defragmenting
        /// does) to ones that are overwritten already; nothing in a file changes.
        fn move_unwritten(
            &self,
            spare: &Path,
            moved: &mut u64,
            stuck: &mut u64,
        ) -> std::io::Result<()> {
            let vol = std::fs::OpenOptions::new()
                .read(true)
                .write(true)
                .open(format!(r"\\.\{}", self.root.trim_end_matches('\\')))?;
            let mut to: Vec<(i64, i64)> = runs(&attributes(spare)?)?
                .into_iter()
                .map(|(_, lcn, n)| (lcn, n))
                .collect();
            std::fs::remove_file(spare)?;
            // NTFS gives out freed clusters again only once its log is written.
            vol.sync_all()?;
            let cluster = cluster(&vol)?;
            let mut dirs = vec![std::path::PathBuf::from(&self.root)];
            while let Some(dir) = dirs.pop() {
                if stopping() {
                    return Ok(());
                }
                let Ok(entries) = std::fs::read_dir(&dir) else {
                    continue;
                };
                for e in entries.flatten() {
                    let Ok(m) = e.metadata() else { continue };
                    let a = m.file_attributes();
                    if a & fs::FILE_ATTRIBUTE_REPARSE_POINT != 0 {
                        continue;
                    }
                    if m.is_dir() {
                        if e.file_name() != DIR {
                            dirs.push(e.path());
                        }
                        continue;
                    }
                    if a & (fs::FILE_ATTRIBUTE_SPARSE_FILE | fs::FILE_ATTRIBUTE_COMPRESSED) != 0 {
                        continue;
                    }
                    let Ok(f) = attributes(&e.path()) else {
                        continue;
                    };
                    let Some(first) = unwritten(&f, cluster) else {
                        continue;
                    };
                    for (vcn, lcn, n) in runs(&f).unwrap_or_default() {
                        // The part of this run that was never written.
                        let skip = (first - vcn).max(0);
                        if lcn < 0 || skip >= n {
                            continue;
                        }
                        let (mut vcn, mut n) = (vcn + skip, n - skip);
                        let mut refused = 0;
                        while n > 0 {
                            let Some((lcn, room)) = to.pop() else {
                                *stuck += n as u64;
                                break;
                            };
                            let k = n.min(room);
                            if move_clusters(&vol, &f, vcn, lcn, k) {
                                *moved += k as u64;
                                (vcn, n) = (vcn + k, n - k);
                                if room > k {
                                    to.push((lcn + k, room - k));
                                }
                            } else if refused < 16 {
                                // Something else may have taken part of it meanwhile.
                                refused += 1;
                                if room > 256 {
                                    to.push((lcn + 256, room - 256));
                                }
                            } else {
                                // A file that can't be moved, such as the page file.
                                to.push((lcn, room));
                                *stuck += n as u64;
                                break;
                            }
                        }
                    }
                }
            }
            vol.sync_all()
        }
    }

    /// Open without getting in the way of programs that use the file.
    fn attributes(p: &Path) -> std::io::Result<std::fs::File> {
        std::fs::OpenOptions::new()
            .access_mode(fs::FILE_READ_ATTRIBUTES)
            .share_mode(fs::FILE_SHARE_READ | fs::FILE_SHARE_WRITE | fs::FILE_SHARE_DELETE)
            .custom_flags(fs::FILE_FLAG_BACKUP_SEMANTICS | fs::FILE_FLAG_OPEN_REPARSE_POINT)
            .open(p)
    }

    /// One control call: the bytes it returned, and whether there is more.
    fn control<T>(
        f: &std::fs::File,
        code: u32,
        input: &T,
        out: &mut [u64],
    ) -> std::io::Result<bool> {
        let mut got = 0u32;
        // SAFETY: the sizes are those of the buffers and the handle is open.
        let ok = unsafe {
            IO::DeviceIoControl(
                f.as_raw_handle(),
                code,
                std::ptr::from_ref(input).cast(),
                std::mem::size_of::<T>() as u32,
                out.as_mut_ptr().cast(),
                std::mem::size_of_val(out) as u32,
                &mut got,
                std::ptr::null_mut(),
            )
        };
        if ok != 0 {
            return Ok(false);
        }
        let e = std::io::Error::last_os_error();
        match e.raw_os_error() {
            Some(234) => Ok(true), // ERROR_MORE_DATA
            _ => Err(e),
        }
    }

    /// Where a file lies: first cluster within the file, on the disk (-1: nowhere), and how many.
    fn runs(f: &std::fs::File) -> std::io::Result<Vec<(i64, i64, i64)>> {
        let mut all = vec![];
        let mut from = 0i64;
        loop {
            let mut out = [0u64; 2 + 2 * 256];
            let more = match control(f, Ioctl::FSCTL_GET_RETRIEVAL_POINTERS, &from, &mut out) {
                // ERROR_HANDLE_EOF: small enough to live in the file table, or empty.
                Err(e) if e.raw_os_error() == Some(38) => return Ok(all),
                r => r?,
            };
            let count = (out[0] as u32 as usize).min(256);
            let mut vcn = out[1] as i64;
            for x in out[2..2 + 2 * count].chunks(2) {
                all.push((vcn, x[1] as i64, x[0] as i64 - vcn));
                vcn = x[0] as i64;
            }
            if !more || count == 0 {
                return Ok(all);
            }
            from = vcn;
        }
    }

    /// The first cluster of `f` that was never written, when it holds any.
    fn unwritten(f: &std::fs::File, cluster: i64) -> Option<i64> {
        let mut i = fs::FILE_STANDARD_INFO::default();
        // SAFETY: the buffer is as large as said and the handle is open.
        let ok = unsafe {
            fs::GetFileInformationByHandleEx(
                f.as_raw_handle(),
                fs::FileStandardInfo,
                std::ptr::from_mut(&mut i).cast(),
                std::mem::size_of_val(&i) as u32,
            )
        };
        if ok == 0 || i.AllocationSize < cluster {
            return None;
        }
        let ask = Ioctl::FILE_REGION_INPUT {
            FileOffset: 0,
            Length: i64::MAX,
            DesiredUsage: Ioctl::FILE_REGION_USAGE_VALID_CACHED_DATA,
        };
        // Two words of header, then offset, length and usage of each region.
        let mut out = [0u64; 2 + 3 * 16];
        if i.EndOfFile > 0 {
            control(f, Ioctl::FSCTL_QUERY_FILE_REGIONS, &ask, &mut out).ok()?;
        }
        let count = (out[1] as u32 as usize).min(16);
        let valid = out[2..2 + 3 * count]
            .chunks(3)
            .filter(|r| r[2] as u32 & Ioctl::FILE_REGION_USAGE_VALID_CACHED_DATA != 0)
            .map(|r| (r[0] + r[1]) as i64)
            .max()
            .unwrap_or(0)
            .min(i.EndOfFile);
        let first = (valid + cluster - 1) / cluster;
        (first * cluster < i.AllocationSize).then_some(first)
    }

    fn move_clusters(vol: &std::fs::File, f: &std::fs::File, vcn: i64, lcn: i64, n: i64) -> bool {
        let d = Ioctl::MOVE_FILE_DATA {
            FileHandle: f.as_raw_handle(),
            StartingVcn: vcn,
            StartingLcn: lcn,
            ClusterCount: n as u32,
        };
        control(vol, Ioctl::FSCTL_MOVE_FILE, &d, &mut []).is_ok()
    }

    fn cluster(vol: &std::fs::File) -> std::io::Result<i64> {
        let mut out = [0u64; 16];
        control(vol, Ioctl::FSCTL_GET_NTFS_VOLUME_DATA, &(), &mut out)?;
        // SAFETY: plain data, smaller than the buffer, whose words are aligned enough.
        let d = unsafe { &*out.as_ptr().cast::<Ioctl::NTFS_VOLUME_DATA_BUFFER>() };
        Ok(i64::from(d.BytesPerCluster))
    }

    /// NTFS: the used length of the file table and the size of one entry.
    fn records(root: &str) -> Option<(u64, u64)> {
        // `\\.\C:` without the trailing backslash is the volume itself.
        let vol = std::fs::File::open(format!(r"\\.\{}", root.trim_end_matches('\\'))).ok()?;
        // SAFETY: plain data, filled by the call below.
        let mut d: Ioctl::NTFS_VOLUME_DATA_BUFFER = unsafe { std::mem::zeroed() };
        let mut got = 0u32;
        // SAFETY: the buffer is as large as said and the handle is open.
        let ok = unsafe {
            IO::DeviceIoControl(
                vol.as_raw_handle(),
                Ioctl::FSCTL_GET_NTFS_VOLUME_DATA,
                std::ptr::null(),
                0,
                std::ptr::from_mut(&mut d).cast(),
                std::mem::size_of_val(&d) as u32,
                &mut got,
                std::ptr::null_mut(),
            )
        };
        (ok != 0).then(|| {
            (
                d.MftValidDataLength as u64,
                u64::from(d.BytesPerFileRecordSegment),
            )
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::sys::FakeSys;
    use mdm_core::Platform;

    #[test]
    fn only_internal_drives_are_overwritten() {
        let sys = FakeSys::new(Platform::Windows);
        sys.answer(
            "powershell.exe",
            0,
            r#"[{"letter":"","bus":"NVMe"},{"letter":"C","bus":"NVMe"},{"letter":"D","bus":"SATA"},
                {"letter":"E","bus":"USB"},{"letter":"F","bus":"iSCSI"},{"letter":"G","bus":"File Backed Virtual"},
                {"letter":"H","bus":"Something New"},{"letter":"I"}]"#,
        );
        assert_eq!(volumes(&sys).unwrap(), ["C:\\", "D:\\"]);
        sys.answer("powershell.exe", 0, "[]");
        assert!(volumes(&sys).is_err());
        sys.answer("powershell.exe", 1, "");
        assert!(volumes(&sys).is_err());
    }

    #[test]
    fn a_manufacturers_script_still_runs_and_comes_back() {
        let sys = FakeSys::new(Platform::Windows);
        let theirs = "\u{feff}<?xml version=\"1.0\" encoding=\"utf-8\"?>\n<Reset>\n\
            <Run Phase=\"BasicReset_AfterImageApply\">\n<Path>Fab\\a.cmd</Path>\n</Run>\n\
            <Run Phase=\"FactoryReset_AfterImageApply\">\n<Path>Fab\\Install.cmd</Path>\n\
            <Param>/all</Param>\n<Duration>2</Duration>\n</Run>\n</Reset>\n";
        sys.put(CONFIG, theirs);
        hook(&sys, b"EXE").unwrap();
        // A second try must not take our own file for the manufacturer's.
        hook(&sys, b"EXE").unwrap();
        let now = sys.file(CONFIG).unwrap();
        assert!(now.contains("Fab\\a.cmd") && now.contains("MyDM\\finish.cmd"));
        assert!(!now.contains("Install.cmd"));
        assert_eq!(now.matches(PHASE).count(), 1);
        let cmd = sys.file(&format!(r"{OURS}\finish.cmd")).unwrap();
        assert!(cmd.contains("call \"%~dp0..\\Fab\\Install.cmd\" /all\r\n"));
        assert!(cmd.contains("\"%%SystemRoot%%\\mydm-erase.exe finish-erase\""));
        unhook(&sys);
        assert_eq!(sys.file(CONFIG).as_deref(), Some(theirs));
        assert_eq!(sys.file(&format!(r"{OURS}\finish.cmd")), None);
    }

    #[test]
    fn without_a_manufacturers_file_ours_goes_again() {
        let sys = FakeSys::new(Platform::Windows);
        hook(&sys, b"EXE").unwrap();
        let now = sys.file(CONFIG).unwrap();
        assert!(now.starts_with("<?xml") && now.contains("MyDM\\finish.cmd"));
        unhook(&sys);
        assert_eq!(sys.file(CONFIG), None);
    }

    #[test]
    fn empty_space_is_filled_and_given_back() {
        let root = std::env::temp_dir().join(format!("mydm-fill-{}", uuid::Uuid::new_v4()));
        // Left by a pass that a restart ended.
        std::fs::create_dir_all(root.join(DIR)).unwrap();
        std::fs::write(root.join(DIR).join("old"), b"x").unwrap();
        std::fs::write(root.join("kept"), b"kept").unwrap();
        // A disk that says it has 20 MB, then one that gets an error, since a test can't fill the
        // real disk.
        struct Small(u32);
        impl Disk for Small {
            fn free(&mut self) -> std::io::Result<u64> {
                self.0 += 1;
                match self.0 {
                    1 => Ok(20 << 20),
                    _ => Err(std::io::Error::other("gone")),
                }
            }
            fn more_records(&mut self) -> bool {
                false
            }
            fn reserve(&mut self, _: &std::fs::File, _: i32) -> bool {
                false
            }
            fn never_written(&mut self, _: &Path) {}
        }
        let mut disk = Small(0);
        assert!(fill(&root, &mut disk).is_err());
        assert_eq!(disk.0, 2);
        assert!(!root.join(DIR).exists());
        assert_eq!(std::fs::read(root.join("kept")).unwrap(), b"kept");
        std::fs::remove_dir_all(root).unwrap();
    }
}
