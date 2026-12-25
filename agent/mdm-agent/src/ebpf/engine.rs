// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! Loading the BPF LSM programs with Aya, their self-test, and the maps the agent fills
//! (docs/design/linux-enforcement-with-ebpf.md, "Build spec"). Programs stay attached as long as
//! the `Ebpf` value lives here; dropping it (a failed self-test, the agent stopping) detaches them.

use super::{btf::Btf, offsets};
use aya::maps::{Array, HashMap as BpfHashMap, MapData};
use aya::programs::Lsm;
use aya::{Btf as AyaBtf, Ebpf, Pod};
use mdm_ebpf_common as c;
use std::sync::Mutex;

/// The programs (`agent/mdm-ebpf`), built by its build.sh.
static OBJECT: &[u8] = aya::include_bytes_aligned!(env!("MDM_EBPF_OBJECT"));

/// Program name, the hook it attaches to, the counter slot it moves. `inode_setattr` has one
/// program per shape of the hook; [`programs`] picks the kernel's.
const PROGRAMS: &[(&str, &str, u32)] = &[
    ("bprm_check_security", "bprm_check_security", c::C_BPRM),
    ("file_permission", "file_permission", c::C_FILE_PERMISSION),
    ("file_open", "file_open", c::C_FILE_OPEN),
    ("file_ioctl", "file_ioctl", c::C_FILE_IOCTL),
    ("inode_create", "inode_create", c::C_INODE_CREATE),
    ("inode_rename", "inode_rename", c::C_INODE_RENAME),
    ("inode_unlink", "inode_unlink", c::C_INODE_UNLINK),
    ("inode_setattr", "inode_setattr", c::C_INODE_SETATTR),
    ("inode_setattr_old", "inode_setattr", c::C_INODE_SETATTR),
];

/// The programs to load on a kernel whose `inode_setattr` takes the idmap first (`shifted`).
pub fn programs(shifted: bool) -> Vec<(&'static str, &'static str, u32)> {
    let skip = if shifted {
        "inode_setattr_old"
    } else {
        "inode_setattr"
    };
    PROGRAMS
        .iter()
        .copied()
        .filter(|(n, _, _)| *n != skip)
        .collect()
}

#[repr(transparent)]
#[derive(Clone, Copy)]
struct Key(c::ExecKey);
// SAFETY: plain repr(C) integers without padding (checked in mdm-ebpf-common's tests).
unsafe impl Pod for Key {}

pub struct Engine {
    ebpf: Ebpf,
}

static ENGINE: Mutex<Option<Engine>> = Mutex::new(None);

pub fn running() -> bool {
    ENGINE.lock().map(|e| e.is_some()).unwrap_or(false)
}

/// Runs `f` on the loaded programs, if any; a map error is logged, never fatal.
pub fn with(f: impl FnOnce(&mut Engine) -> Result<(), String>) {
    let mut g = ENGINE.lock().unwrap_or_else(|e| e.into_inner());
    if let Some(e) = g.as_mut() {
        if let Err(err) = f(e) {
            tracing::warn!(error = %err, "eBPF map update");
        }
    }
}

pub fn start() -> Result<(), String> {
    let mut g = ENGINE.lock().unwrap_or_else(|e| e.into_inner());
    if g.is_some() {
        return Ok(());
    }
    let raw = std::fs::read("/sys/kernel/btf/vmlinux").map_err(|e| format!("kernel BTF: {e}"))?;
    let offs = offsets(&Btf::parse(&raw)?)?;
    let mut ebpf = Ebpf::load(OBJECT).map_err(|e| format!("load: {e}"))?;
    {
        let mut o: Array<&mut MapData, u64> =
            Array::try_from(ebpf.map_mut(c::OFFSETS).ok_or("no OFFSETS map")?)
                .map_err(|e| e.to_string())?;
        let (dev, ino) = own_file();
        let mut all = offs;
        all[c::OFF_AGENT_DEV as usize] = dev;
        all[c::OFF_AGENT_INO as usize] = ino;
        for (i, v) in all.iter().enumerate() {
            o.set(i as u32, v, 0).map_err(|e| e.to_string())?;
        }
    }
    let btf = AyaBtf::from_sys_fs().map_err(|e| format!("btf: {e}"))?;
    let chosen = programs(offs[c::OFF_SETATTR_DENTRY_ARG as usize] == 1);
    for (name, hook, _) in &chosen {
        let p: &mut Lsm = ebpf
            .program_mut(name)
            .ok_or_else(|| format!("program {name} missing"))?
            .try_into()
            .map_err(|e| format!("{hook}: {e}"))?;
        // A kernel the programs fail to verify on is `unsupported`, never `failed`.
        p.load(hook, &btf)
            .map_err(|e| format!("{hook}: verifier: {e}"))?;
        p.attach().map_err(|e| format!("{hook}: attach: {e}"))?;
    }
    let e = Engine { ebpf };
    // Proven to run, or not used at all: an attach can succeed and never fire.
    let before = e.counts()?;
    self_test();
    let after = e.counts()?;
    let silent: Vec<&str> = chosen
        .iter()
        .filter(|(_, _, slot)| after[*slot as usize] <= before[*slot as usize])
        .map(|(_, h, _)| *h)
        .collect();
    if !silent.is_empty() {
        return Err(format!(
            "attached but never ran ({}); is bpf in the kernel's lsm= list?",
            silent.join(", ")
        ));
    }
    tracing::info!("eBPF programs loaded and proven");
    *g = Some(e);
    Ok(())
}

/// The agent's own program file, which exec control never refuses.
fn own_file() -> (u64, u64) {
    use std::os::unix::fs::MetadataExt;
    std::fs::metadata("/proc/self/exe")
        .map(|m| (u64::from(super::kernel_dev_of(m.dev())), m.ino()))
        .unwrap_or((0, 0))
}

extern "C" {
    fn ioctl(fd: i32, req: u64, ...) -> i32;
}

/// Something every program sees: a program start, a file opened for writing and written,
/// an ioctl, a file made, renamed, changed and removed.
fn self_test() {
    use std::io::Write;
    use std::os::fd::AsRawFd;
    let _ = std::process::Command::new("/bin/true").status();
    let dir = std::path::Path::new("/run/mydm-ebpf-test");
    let _ = std::fs::create_dir_all(dir);
    let a = dir.join("a");
    if let Ok(mut f) = std::fs::File::create(&a) {
        let _ = f.write_all(b"x");
        let mut n: i32 = 0;
        // FIONREAD: harmless on any file.
        unsafe { ioctl(f.as_raw_fd(), 0x541b, &mut n as *mut i32) };
    }
    let _ = std::fs::set_permissions(&a, std::os::unix::fs::PermissionsExt::from_mode(0o600));
    let b = dir.join("b");
    let _ = std::fs::rename(&a, &b);
    let _ = std::fs::remove_file(&b);
    let _ = std::fs::remove_dir(dir);
}

impl Engine {
    fn counts(&self) -> Result<Vec<u64>, String> {
        let a: Array<&MapData, u64> =
            Array::try_from(self.ebpf.map(c::COUNTS).ok_or("no COUNTS map")?)
                .map_err(|e| e.to_string())?;
        (0..c::COUNT_SLOTS)
            .map(|i| a.get(&i, 0).map_err(|e| e.to_string()))
            .collect()
    }

    pub fn set_verdict(&mut self, key: c::ExecKey, allow: bool) -> Result<(), String> {
        let mut m: BpfHashMap<&mut MapData, Key, u8> = BpfHashMap::try_from(
            self.ebpf
                .map_mut(c::EXEC_VERDICTS)
                .ok_or("no verdict map")?,
        )
        .map_err(|e| e.to_string())?;
        let v = if allow {
            c::VERDICT_ALLOW
        } else {
            c::VERDICT_BLOCK
        };
        m.insert(&Key(key), &v, 0).map_err(|e| e.to_string())
    }

    pub fn replace_verdicts(
        &mut self,
        mode: u32,
        all: &[(c::ExecKey, bool)],
    ) -> Result<(), String> {
        {
            let mut m: BpfHashMap<&mut MapData, Key, u8> = BpfHashMap::try_from(
                self.ebpf
                    .map_mut(c::EXEC_VERDICTS)
                    .ok_or("no verdict map")?,
            )
            .map_err(|e| e.to_string())?;
            let old: Vec<Key> = m.keys().filter_map(Result::ok).collect();
            let keep: std::collections::HashSet<c::ExecKey> = all.iter().map(|(k, _)| *k).collect();
            for k in old.iter().filter(|k| !keep.contains(&k.0)) {
                let _ = m.remove(k);
            }
            for (k, allow) in all {
                let v = if *allow {
                    c::VERDICT_ALLOW
                } else {
                    c::VERDICT_BLOCK
                };
                m.insert(&Key(*k), &v, 0).map_err(|e| e.to_string())?;
            }
        }
        let mut a: Array<&mut MapData, u32> =
            Array::try_from(self.ebpf.map_mut(c::EXEC_MODE).ok_or("no mode map")?)
                .map_err(|e| e.to_string())?;
        a.set(0, &mode, 0).map_err(|e| e.to_string())
    }

    pub fn replace_ro(&mut self, devs: &[u32]) -> Result<(), String> {
        let mut m: BpfHashMap<&mut MapData, u32, u8> =
            BpfHashMap::try_from(self.ebpf.map_mut(c::RO_DEVICES).ok_or("no device map")?)
                .map_err(|e| e.to_string())?;
        let old: Vec<u32> = m.keys().filter_map(Result::ok).collect();
        for k in old.iter().filter(|k| !devs.contains(k)) {
            let _ = m.remove(k);
        }
        for d in devs {
            m.insert(d, &1, 0).map_err(|e| e.to_string())?;
        }
        Ok(())
    }
}
