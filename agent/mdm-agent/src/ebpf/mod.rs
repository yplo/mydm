// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! eBPF on Linux (docs/design/linux-enforcement-with-ebpf.md, "Build spec"): what the kernel
//! supports (inventory section `kernel_security`), and the BPF LSM programs of `agent/mdm-ebpf`:
//! loaded once, proven to run, then fed by the agent: read-only USB disks (`RO_DEVICES`, from the
//! kernel's own read-only flags) and exec verdicts (`EXEC_VERDICTS`, from app control's decisions).
//!
//! The programs come with the cargo feature `ebpf` (the object, built by `agent/mdm-ebpf/build.sh`,
//! named by `MDM_EBPF_OBJECT` at build time). Without it, or when the kernel can't run them, every
//! eBPF control is `unsupported` and the fallbacks (fanotify, udev and `BLKROSET`) do the work.

pub mod boot;
pub mod btf;
#[cfg(all(target_os = "linux", feature = "ebpf"))]
mod engine;

use mdm_ebpf_common as c;
use serde::Serialize;
use std::collections::HashMap;
use std::path::Path;
use std::sync::atomic::{AtomicU32, AtomicUsize, Ordering};
use std::sync::Mutex;

/// The exec mode and read-only device count the kernel holds now (for the inventory).
static EXEC_NOW: AtomicU32 = AtomicU32::new(c::EXEC_OFF);
static RO_NOW: AtomicUsize = AtomicUsize::new(0);

/// Inventory section.
pub const SECTION: &str = "kernel_security";

/// Whether the kernel runs BPF LSM programs.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum BpfLsm {
    /// `bpf` is in the active LSM list and the programs ran their self-test.
    Active,
    /// The kernel has BPF LSM but `bpf` isn't in `lsm=` (Ubuntu's default), or the programs
    /// aren't loaded.
    Inactive,
    /// No BTF, kernel too old, or the agent was built without the programs.
    Unavailable,
}

#[derive(Debug, Clone, Serialize, PartialEq)]
pub struct Control {
    pub name: &'static str,
    /// `ebpf`, `fanotify`, `udev` or `none`.
    pub mechanism: &'static str,
    /// `active`, `audit`, `off`, or why not.
    pub state: String,
}

#[derive(Debug, Clone, Serialize, PartialEq)]
pub struct KernelSecurity {
    pub lsms: Option<Vec<String>>,
    pub btf: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub lockdown: Option<String>,
    pub kernel: Option<String>,
    pub bpf_lsm: BpfLsm,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub detail: Option<String>,
    pub controls: Vec<Control>,
}

/// `[none] integrity confidentiality` -> `integrity`.
pub fn lockdown_mode(text: &str) -> Option<String> {
    let start = text.find('[')? + 1;
    let end = start + text[start..].find(']')?;
    Some(text[start..end].to_string())
}

pub fn parse_lsms(text: &str) -> Vec<String> {
    text.trim()
        .split(',')
        .filter(|s| !s.is_empty())
        .map(str::to_string)
        .collect()
}

/// `6.8.0-51-generic` -> (6, 8).
pub fn kernel_version(release: &str) -> Option<(u32, u32)> {
    let mut it = release.trim().split(['.', '-']);
    Some((it.next()?.parse().ok()?, it.next()?.parse().ok()?))
}

/// What could be read before trying to load anything.
pub fn probe(
    read: &dyn Fn(&str) -> Option<String>,
    exists: &dyn Fn(&str) -> bool,
) -> KernelSecurity {
    let lsms = read("/sys/kernel/security/lsm").map(|t| parse_lsms(&t));
    let kernel = read("/proc/sys/kernel/osrelease").map(|s| s.trim().to_string());
    let btf = exists("/sys/kernel/btf/vmlinux");
    let new_enough = kernel
        .as_deref()
        .and_then(kernel_version)
        .is_some_and(|v| v >= (5, 7));
    let listed = lsms.as_ref().is_some_and(|l| l.iter().any(|m| m == "bpf"));
    let (bpf_lsm, detail) = if !btf {
        (
            BpfLsm::Unavailable,
            Some("the kernel has no BTF type information".into()),
        )
    } else if !new_enough {
        (
            BpfLsm::Unavailable,
            Some("BPF LSM needs kernel 5.7 or later".into()),
        )
    } else if !cfg!(feature = "ebpf") {
        (
            BpfLsm::Unavailable,
            Some("this agent was built without its eBPF programs".into()),
        )
    } else if lsms.is_some() && !listed {
        (
            BpfLsm::Inactive,
            Some("bpf isn't in the kernel's active security modules (lsm=)".into()),
        )
    } else {
        // Proven only by the self-test (`start`).
        (BpfLsm::Inactive, None)
    };
    KernelSecurity {
        lsms,
        btf,
        lockdown: read("/sys/kernel/security/lockdown").and_then(|t| lockdown_mode(&t)),
        kernel,
        bpf_lsm,
        detail,
        controls: vec![],
    }
}

/// Where each needed field sits in this kernel, as the `OFFSETS` array.
pub fn offsets(b: &btf::Btf) -> Result<[u64; c::OFFSET_SLOTS as usize], String> {
    let need = |s: &str, f: &str| {
        b.offset(s, f)
            .map(u64::from)
            .ok_or_else(|| format!("struct {s} has no field {f} in this kernel"))
            .and_then(|o| {
                (o <= c::MAX_FIELD_OFFSET)
                    .then_some(o)
                    .ok_or_else(|| format!("struct {s} field {f} sits too far in ({o})"))
            })
    };
    let mut o = [0u64; c::OFFSET_SLOTS as usize];
    o[c::OFF_BPRM_FILE as usize] = need("linux_binprm", "file")?;
    o[c::OFF_FILE_INODE as usize] = need("file", "f_inode")?;
    o[c::OFF_FILE_MODE as usize] = need("file", "f_mode")?;
    o[c::OFF_INODE_MODE as usize] = need("inode", "i_mode")?;
    o[c::OFF_INODE_INO as usize] = need("inode", "i_ino")?;
    o[c::OFF_INODE_SB as usize] = need("inode", "i_sb")?;
    o[c::OFF_INODE_RDEV as usize] = need("inode", "i_rdev")?;
    // `i_ctime` (timespec64, seconds first) until 6.5, `__i_ctime` in 6.6 to 6.10,
    // `i_ctime_sec` since 6.11.
    o[c::OFF_INODE_CTIME as usize] = b
        .first_offset("inode", &["i_ctime_sec", "__i_ctime", "i_ctime"])
        .map(|(_, v)| u64::from(v))
        .filter(|o| *o <= c::MAX_FIELD_OFFSET)
        .ok_or("struct inode has no change time this agent knows")?;
    o[c::OFF_SB_DEV as usize] = need("super_block", "s_dev")?;
    o[c::OFF_DENTRY_SB as usize] = need("dentry", "d_sb")?;
    // inode_setattr took (dentry, attr) before 6.3 and (idmap, dentry, attr) since.
    o[c::OFF_SETATTR_DENTRY_ARG as usize] = match b.func_params("bpf_lsm_inode_setattr") {
        Some(3) => 1,
        Some(2) => 0,
        other => return Err(format!("inode_setattr takes {other:?} parameters")),
    };
    o[c::OFF_READY as usize] = 1;
    Ok(o)
}

/// The kernel's `dev_t` from a `stat` device number (glibc's `major`/`minor`).
pub fn kernel_dev_of(st_dev: u64) -> u32 {
    let major = ((st_dev >> 8) & 0xfff) | ((st_dev >> 32) & !0xfff);
    let minor = (st_dev & 0xff) | ((st_dev >> 12) & !0xff);
    c::kernel_dev(major as u32, minor as u32)
}

/// `8:16` -> the kernel's `dev_t`.
pub fn parse_dev(text: &str) -> Option<u32> {
    let (a, b) = text.trim().split_once(':')?;
    Some(c::kernel_dev(a.parse().ok()?, b.parse().ok()?))
}

/// The block devices the kernel holds read-only that sit on USB: each disk under
/// `<root>/block` whose `ro` is 1 and whose device path goes through a USB bus, and its partitions.
pub fn usb_read_only_devices(root: &Path) -> Vec<u32> {
    let mut out = vec![];
    let Ok(disks) = std::fs::read_dir(root.join("block")) else {
        return out;
    };
    for d in disks.flatten() {
        let dir = d.path();
        let on_usb = std::fs::canonicalize(&dir)
            .map(|p| p.to_string_lossy().contains("/usb"))
            .unwrap_or(false);
        let ro = std::fs::read_to_string(dir.join("ro")).is_ok_and(|s| s.trim() == "1");
        if !(on_usb && ro) {
            continue;
        }
        if let Some(dev) = std::fs::read_to_string(dir.join("dev"))
            .ok()
            .and_then(|s| parse_dev(&s))
        {
            out.push(dev);
        }
        let name = d.file_name().to_string_lossy().to_string();
        for p in std::fs::read_dir(&dir).into_iter().flatten().flatten() {
            if p.file_name().to_string_lossy().starts_with(&name) {
                if let Some(dev) = std::fs::read_to_string(p.path().join("dev"))
                    .ok()
                    .and_then(|s| parse_dev(&s))
                {
                    out.push(dev);
                }
            }
        }
    }
    out.sort_unstable();
    out.dedup();
    out.truncate(c::MAX_RO_DEVICES as usize);
    out
}

/// How exec control runs in the kernel (`desktop.app_control@1` `enforcement.linux`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ExecMode {
    Off,
    /// Only files with a block verdict are refused.
    BlockList,
    /// Allow list; fanotify decides files without a verdict.
    AllowListShared,
    /// Allow list; a file without a verdict is refused.
    AllowListStrict,
}

impl ExecMode {
    fn value(self) -> u32 {
        match self {
            ExecMode::Off => c::EXEC_OFF,
            ExecMode::BlockList => c::EXEC_BLOCK_LIST,
            ExecMode::AllowListShared => c::EXEC_ALLOW_LIST_SHARED,
            ExecMode::AllowListStrict => c::EXEC_ALLOW_LIST_STRICT,
        }
    }
}

/// What the agent keeps beside the kernel's map: the path each verdict was decided for, so a
/// policy change decides them again instead of emptying the map.
static VERDICTS: Mutex<Option<HashMap<c::ExecKey, (String, bool)>>> = Mutex::new(None);

/// Where programs live: decided before an eBPF-only allow list starts refusing, so the system's
/// own programs never meet an empty map. (folder, how many levels down)
const SEED_DIRS: &[(&str, u32)] = &[
    ("/usr/bin", 0),
    ("/usr/sbin", 0),
    ("/bin", 0),
    ("/sbin", 0),
    ("/usr/local/bin", 0),
    ("/usr/local/sbin", 0),
    ("/usr/libexec", 3),
    ("/usr/lib/systemd", 2),
    ("/usr/lib/udev", 1),
];

/// Executable regular files under the seed folders, at most the map's size.
pub fn seed_paths() -> Vec<String> {
    fn walk(dir: &Path, depth: u32, out: &mut Vec<String>) {
        let Ok(rd) = std::fs::read_dir(dir) else {
            return;
        };
        for e in rd.flatten() {
            if out.len() >= c::MAX_EXEC_VERDICTS as usize / 2 {
                return;
            }
            let Ok(ft) = e.file_type() else { continue };
            let p = e.path();
            if ft.is_dir() {
                if depth > 0 {
                    walk(&p, depth - 1, out);
                }
            } else if executable(&p) {
                out.push(p.to_string_lossy().into_owned());
            }
        }
    }
    let mut out = vec![];
    for (d, depth) in SEED_DIRS {
        walk(Path::new(d), *depth, &mut out);
    }
    out
}

#[cfg(unix)]
fn executable(p: &Path) -> bool {
    use std::os::unix::fs::PermissionsExt;
    std::fs::metadata(p).is_ok_and(|m| m.is_file() && m.permissions().mode() & 0o111 != 0)
}

#[cfg(not(unix))]
fn executable(_: &Path) -> bool {
    false
}

/// The key of a program file by its path (following links, as exec does).
#[cfg(unix)]
pub fn key_of_path(path: &str) -> Option<c::ExecKey> {
    use std::os::unix::fs::MetadataExt;
    let m = std::fs::metadata(path).ok()?;
    Some(c::ExecKey {
        dev: kernel_dev_of(m.dev()),
        pad: 0,
        ino: m.ino(),
        ctime: m.ctime(),
    })
}

#[cfg(not(unix))]
pub fn key_of_path(_: &str) -> Option<c::ExecKey> {
    None
}

/// The key of an open program file.
#[cfg(unix)]
pub fn exec_key(file: &std::fs::File) -> Option<c::ExecKey> {
    use std::os::unix::fs::MetadataExt;
    let m = file.metadata().ok()?;
    Some(c::ExecKey {
        dev: kernel_dev_of(m.dev()),
        pad: 0,
        ino: m.ino(),
        ctime: m.ctime(),
    })
}

/// App control decided `file` (from fanotify): the kernel remembers it. No-op while the programs
/// aren't running.
#[cfg(unix)]
pub fn record_exec(file: &std::fs::File, path: &str, allow: bool) {
    if !running() {
        return;
    }
    let Some(key) = exec_key(file) else { return };
    let mut g = VERDICTS.lock().unwrap_or_else(|e| e.into_inner());
    let v = g.get_or_insert_with(HashMap::new);
    if v.len() >= c::MAX_EXEC_VERDICTS as usize && !v.contains_key(&key) {
        return;
    }
    v.insert(key, (path.to_string(), allow));
    #[cfg(all(target_os = "linux", feature = "ebpf"))]
    engine::with(|e| e.set_verdict(key, allow));
}

/// Decides every path again with `judge` (None: forget it): the remembered ones, and for an
/// eBPF-only allow list also [`seed_paths`]. Pure, so it is tested without a kernel.
pub fn rejudge(
    known: &HashMap<c::ExecKey, (String, bool)>,
    seed: &[String],
    key_of: &dyn Fn(&str) -> Option<c::ExecKey>,
    judge: &dyn Fn(&str) -> Option<bool>,
) -> HashMap<c::ExecKey, (String, bool)> {
    let mut out = HashMap::new();
    let mut seen = std::collections::HashSet::new();
    for path in known.values().map(|(p, _)| p).chain(seed.iter()) {
        if out.len() >= c::MAX_EXEC_VERDICTS as usize || !seen.insert(path.clone()) {
            continue;
        }
        // Content changed since: a new change time, so a new key.
        if let (Some(key), Some(allow)) = (key_of(path), judge(path)) {
            out.insert(key, (path.clone(), allow));
        }
    }
    out
}

/// The policy changed (or the programs just started): decide every remembered file again with
/// `judge`, seed the system's programs for an eBPF-only allow list, then set the mode. The map is
/// filled before the mode changes, so a stricter mode never meets an empty map.
pub fn set_exec(mode: ExecMode, judge: &dyn Fn(&str) -> Option<bool>) {
    let mut g = VERDICTS.lock().unwrap_or_else(|e| e.into_inner());
    let known = g.take().unwrap_or_default();
    let fresh = if mode == ExecMode::Off || !running() {
        HashMap::new()
    } else {
        let seed = if mode == ExecMode::AllowListStrict {
            seed_paths()
        } else {
            vec![]
        };
        rejudge(&known, &seed, &key_of_path, judge)
    };
    #[cfg(all(target_os = "linux", feature = "ebpf"))]
    {
        let all: Vec<(c::ExecKey, bool)> = fresh.iter().map(|(k, (_, a))| (*k, *a)).collect();
        engine::with(|e| e.replace_verdicts(mode.value(), &all));
    }
    #[cfg(not(all(target_os = "linux", feature = "ebpf")))]
    let _ = mode.value();
    EXEC_NOW.store(
        if running() { mode.value() } else { c::EXEC_OFF },
        Ordering::Relaxed,
    );
    *g = Some(fresh);
}

/// Read-only USB disks changed (a round or a uevent): the kernel refuses writes to these.
pub fn sync_read_only_usb() {
    #[cfg(all(target_os = "linux", feature = "ebpf"))]
    {
        if !running() {
            return;
        }
        let devs = usb_read_only_devices(Path::new("/sys"));
        RO_NOW.store(devs.len(), Ordering::Relaxed);
        engine::with(|e| e.replace_ro(&devs));
    }
}

/// A disk came or changed: sync a few times over the next seconds, since udev marks it read-only
/// only after the kernel's event.
pub fn sync_read_only_usb_soon() {
    if !running() {
        return;
    }
    let _ = std::thread::Builder::new()
        .name("ebpf-usb-ro".into())
        .spawn(|| {
            for ms in [300, 1_000, 3_000] {
                std::thread::sleep(std::time::Duration::from_millis(ms));
                sync_read_only_usb();
            }
        });
}

/// Whether the programs are loaded and passed their self-test.
pub fn running() -> bool {
    #[cfg(all(target_os = "linux", feature = "ebpf"))]
    {
        engine::running()
    }
    #[cfg(not(all(target_os = "linux", feature = "ebpf")))]
    {
        false
    }
}

/// Load and prove the programs once (the agent's start and daily check). Returns what the kernel
/// supports, with `bpf_lsm` `active` only after the self-test.
pub fn start() -> KernelSecurity {
    let read = |p: &str| std::fs::read_to_string(p).ok();
    let exists = |p: &str| Path::new(p).exists();
    #[allow(unused_mut)]
    let mut ks = probe(&read, &exists);
    #[cfg(all(target_os = "linux", feature = "ebpf"))]
    if ks.bpf_lsm != BpfLsm::Unavailable && !(ks.lsms.is_some() && ks.detail.is_some()) {
        match engine::start() {
            Ok(()) => {
                ks.bpf_lsm = BpfLsm::Active;
                ks.detail = None;
            }
            Err(e) => {
                tracing::warn!(error = %e, "eBPF programs not used");
                ks.detail = Some(short_detail(&e));
            }
        }
    }
    *START_DETAIL.lock().unwrap() = if ks.bpf_lsm == BpfLsm::Active {
        None
    } else {
        ks.detail.clone()
    };
    ks
}

/// How each control is enforced in the kernel now. fanotify and udev are reported by their own
/// settings; this names the eBPF part, or `none` with the reason.
pub fn controls() -> Vec<Control> {
    let on = running();
    let exec = EXEC_NOW.load(Ordering::Relaxed);
    vec![
        Control {
            name: "app_control_exec",
            mechanism: if on && exec != c::EXEC_OFF {
                "ebpf"
            } else {
                "fanotify"
            },
            state: match exec {
                _ if !on => "ebpf not running".into(),
                c::EXEC_BLOCK_LIST => "block list".into(),
                c::EXEC_ALLOW_LIST_SHARED => "allow list, fanotify for new files".into(),
                c::EXEC_ALLOW_LIST_STRICT => "allow list, ebpf only".into(),
                _ => "off".into(),
            },
        },
        Control {
            name: "usb_write_block",
            mechanism: if on { "ebpf" } else { "udev" },
            state: format!("{} read-only disk devices", RO_NOW.load(Ordering::Relaxed)),
        },
    ]
}

/// Why the last start didn't load the programs, kept for the inventory.
static START_DETAIL: std::sync::Mutex<Option<String>> = std::sync::Mutex::new(None);

/// A reason short enough for the console: the verifier's log runs to kilobytes, and its first
/// and last lines say what went wrong.
pub fn short_detail(d: &str) -> String {
    const MAX: usize = 600;
    if d.chars().count() <= MAX {
        return d.to_string();
    }
    let head: String = d.lines().next().unwrap_or("").chars().take(200).collect();
    let mut tail: Vec<&str> = d
        .lines()
        .rev()
        .filter(|l| !l.trim().is_empty())
        .take(3)
        .collect();
    tail.reverse();
    let tail = tail.join("\n");
    let room = MAX.saturating_sub(head.chars().count() + 3);
    let skip = tail.chars().count().saturating_sub(room);
    format!("{head} … {}", tail.chars().skip(skip).collect::<String>())
}

/// The inventory section, with how each control is enforced now.
pub fn inventory(controls: Vec<Control>) -> KernelSecurity {
    let read = |p: &str| std::fs::read_to_string(p).ok();
    let exists = |p: &str| Path::new(p).exists();
    let mut ks = probe(&read, &exists);
    if running() {
        ks.bpf_lsm = BpfLsm::Active;
        ks.detail = None;
    } else if ks.detail.is_none() {
        // The kernel would run them, but loading failed (the verifier's reason).
        ks.detail = START_DETAIL.lock().unwrap().clone();
    }
    ks.controls = controls;
    ks
}

#[cfg(test)]
mod tests;
