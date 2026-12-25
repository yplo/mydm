// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! The agent's BPF LSM programs (docs/design/linux-enforcement-with-ebpf.md, "Build spec"):
//! exec control on `bprm_check_security`, and USB write blocking on the file and inode hooks.
//!
//! Every kernel structure is read with `bpf_probe_read_kernel` at offsets the agent found in the
//! running kernel's BTF and wrote into `OFFSETS` (mdm-ebpf-common has the slots); until it has, every
//! program allows everything. Each program moves its counter on every call, so the agent can prove
//! it runs (an attach can succeed and never fire: docs/design/linux-bpf-lsm-spike.md). A non-zero
//! answer of an earlier program on the same hook is always kept.
#![no_std]
#![no_main]

use aya_ebpf::{
    helpers::bpf_probe_read_kernel,
    macros::{lsm, map},
    maps::{Array, HashMap},
    programs::LsmContext,
};
use mdm_ebpf_common as c;

#[map(name = "OFFSETS")]
static OFFSETS: Array<u64> = Array::with_max_entries(c::OFFSET_SLOTS, 0);

#[map(name = "COUNTS")]
static COUNTS: Array<u64> = Array::with_max_entries(c::COUNT_SLOTS, 0);

#[map(name = "EXEC_VERDICTS")]
static EXEC_VERDICTS: HashMap<c::ExecKey, u8> = HashMap::with_max_entries(c::MAX_EXEC_VERDICTS, 0);

#[map(name = "EXEC_MODE")]
static EXEC_MODE: Array<u32> = Array::with_max_entries(1, 0);

#[map(name = "RO_DEVICES")]
static RO_DEVICES: HashMap<u32, u8> = HashMap::with_max_entries(c::MAX_RO_DEVICES, 0);

fn off(slot: u32) -> u64 {
    OFFSETS.get(slot).copied().unwrap_or(0)
}

fn ready() -> bool {
    off(c::OFF_READY) != 0
}

fn bump(slot: u32) {
    if let Some(p) = COUNTS.get_ptr_mut(slot) {
        unsafe { *p += 1 };
    }
}

/// A value of type `T` at `base + offset` in kernel memory. The offset is masked to
/// [`c::MAX_FIELD_OFFSET`]: a hook's own arguments are typed (BTF) pointers, and the verifier
/// refuses to add an offset to one unless the offset is bounded ("math between trusted_ptr_
/// pointer and register with unbounded min value", Ubuntu 24.04, 23 Dec 2026). The agent never
/// hands over a larger offset.
fn read<T: Copy>(base: u64, slot: u32) -> Option<T> {
    if base == 0 {
        return None;
    }
    let off = off(slot) & c::MAX_FIELD_OFFSET;
    unsafe { bpf_probe_read_kernel((base + off) as *const T).ok() }
}

/// The `inode` of a `file`.
fn file_inode(file: u64) -> Option<u64> {
    read::<u64>(file, c::OFF_FILE_INODE)
}

/// Whether writes through this inode reach a read-only USB disk: a file on a file system the disk
/// holds, or the disk's own device node.
fn read_only(inode: u64) -> bool {
    let mode: u16 = read(inode, c::OFF_INODE_MODE).unwrap_or(0);
    if mode & c::S_IFMT == c::S_IFBLK {
        if let Some(rdev) = read::<u32>(inode, c::OFF_INODE_RDEV) {
            if unsafe { RO_DEVICES.get(&rdev) }.is_some() {
                return true;
            }
        }
    }
    match read::<u64>(inode, c::OFF_INODE_SB).and_then(|sb| read::<u32>(sb, c::OFF_SB_DEV)) {
        Some(dev) => unsafe { RO_DEVICES.get(&dev) }.is_some(),
        None => false,
    }
}

fn refuse_write() -> i32 {
    bump(c::C_WRITE_REFUSED);
    -c::EROFS
}

#[lsm(hook = "bprm_check_security")]
pub fn bprm_check_security(ctx: LsmContext) -> i32 {
    let previous: i32 = unsafe { ctx.arg(1) };
    if previous != 0 {
        return previous;
    }
    bump(c::C_BPRM);
    if !ready() {
        return 0;
    }
    let mode = EXEC_MODE.get(0).copied().unwrap_or(c::EXEC_OFF);
    if mode == c::EXEC_OFF {
        return 0;
    }
    let bprm: u64 = unsafe { ctx.arg(0) };
    let Some(inode) = read::<u64>(bprm, c::OFF_BPRM_FILE).and_then(file_inode) else {
        return 0;
    };
    let Some(dev) =
        read::<u64>(inode, c::OFF_INODE_SB).and_then(|sb| read::<u32>(sb, c::OFF_SB_DEV))
    else {
        return 0;
    };
    let ino: u64 = read(inode, c::OFF_INODE_INO).unwrap_or(0);
    // The agent itself is never refused.
    if u64::from(dev) == off(c::OFF_AGENT_DEV) && ino == off(c::OFF_AGENT_INO) {
        return 0;
    }
    let key = c::ExecKey {
        dev,
        pad: 0,
        ino,
        ctime: read(inode, c::OFF_INODE_CTIME).unwrap_or(0),
    };
    let verdict = unsafe { EXEC_VERDICTS.get(&key) }.copied();
    let refuse = match verdict {
        Some(v) => v == c::VERDICT_BLOCK,
        None => mode == c::EXEC_ALLOW_LIST_STRICT,
    };
    if refuse {
        bump(c::C_EXEC_REFUSED);
        return -c::EPERM;
    }
    0
}

#[lsm(hook = "file_permission")]
pub fn file_permission(ctx: LsmContext) -> i32 {
    let previous: i32 = unsafe { ctx.arg(2) };
    if previous != 0 {
        return previous;
    }
    bump(c::C_FILE_PERMISSION);
    let mask: u32 = unsafe { ctx.arg(1) };
    if !ready() || mask & c::MAY_WRITE == 0 {
        return 0;
    }
    match file_inode(unsafe { ctx.arg(0) }) {
        Some(inode) if read_only(inode) => refuse_write(),
        _ => 0,
    }
}

#[lsm(hook = "file_open")]
pub fn file_open(ctx: LsmContext) -> i32 {
    let previous: i32 = unsafe { ctx.arg(1) };
    if previous != 0 {
        return previous;
    }
    bump(c::C_FILE_OPEN);
    if !ready() {
        return 0;
    }
    let file: u64 = unsafe { ctx.arg(0) };
    let mode: u32 = read(file, c::OFF_FILE_MODE).unwrap_or(0);
    if mode & c::FMODE_WRITE == 0 {
        return 0;
    }
    match file_inode(file) {
        Some(inode) if read_only(inode) => refuse_write(),
        _ => 0,
    }
}

#[lsm(hook = "file_ioctl")]
pub fn file_ioctl(ctx: LsmContext) -> i32 {
    let previous: i32 = unsafe { ctx.arg(3) };
    if previous != 0 {
        return previous;
    }
    bump(c::C_FILE_IOCTL);
    let cmd: u32 = unsafe { ctx.arg(1) };
    if !ready() || cmd != c::BLKROSET {
        return 0;
    }
    // Only the agent turns a read-only disk writable again, and it takes the disk out of the map
    // first: so any BLKROSET on a listed disk is refused.
    match file_inode(unsafe { ctx.arg(0) }) {
        Some(inode) if read_only(inode) => refuse_write(),
        _ => 0,
    }
}

/// Hooks whose first argument is the directory inode the change happens in.
fn dir_hook(ctx: &LsmContext, previous_arg: usize, counter: u32) -> i32 {
    let previous: i32 = unsafe { ctx.arg(previous_arg) };
    if previous != 0 {
        return previous;
    }
    bump(counter);
    if !ready() {
        return 0;
    }
    let dir: u64 = unsafe { ctx.arg(0) };
    if read_only(dir) {
        refuse_write()
    } else {
        0
    }
}

#[lsm(hook = "inode_create")]
pub fn inode_create(ctx: LsmContext) -> i32 {
    dir_hook(&ctx, 3, c::C_INODE_CREATE)
}

#[lsm(hook = "inode_unlink")]
pub fn inode_unlink(ctx: LsmContext) -> i32 {
    dir_hook(&ctx, 2, c::C_INODE_UNLINK)
}

#[lsm(hook = "inode_rename")]
pub fn inode_rename(ctx: LsmContext) -> i32 {
    // old_dir, old_dentry, new_dir, new_dentry: either side on a read-only disk is a write there.
    let previous: i32 = unsafe { ctx.arg(4) };
    if previous != 0 {
        return previous;
    }
    bump(c::C_INODE_RENAME);
    if !ready() {
        return 0;
    }
    let (old_dir, new_dir): (u64, u64) = unsafe { (ctx.arg(0), ctx.arg(2)) };
    if read_only(old_dir) || read_only(new_dir) {
        refuse_write()
    } else {
        0
    }
}

/// The dentry's file system holds a read-only USB disk.
fn setattr_refused(dentry: u64) -> i32 {
    bump(c::C_INODE_SETATTR);
    if !ready() {
        return 0;
    }
    match read::<u64>(dentry, c::OFF_DENTRY_SB).and_then(|sb| read::<u32>(sb, c::OFF_SB_DEV)) {
        Some(dev) if unsafe { RO_DEVICES.get(&dev) }.is_some() => refuse_write(),
        _ => 0,
    }
}

/// `inode_setattr(idmap, dentry, attr)`, kernels since the hook took the idmap. Two programs, and
/// the agent loads the one this kernel's hook fits: the verifier checks every argument a program
/// reads against the hook, also on a branch the kernel would never take (Ubuntu 24.04 and Rocky
/// 10, 23 Dec 2026).
#[lsm(hook = "inode_setattr")]
pub fn inode_setattr(ctx: LsmContext) -> i32 {
    let previous: i32 = unsafe { ctx.arg(3) };
    if previous != 0 {
        return previous;
    }
    setattr_refused(unsafe { ctx.arg(1) })
}

/// `inode_setattr(dentry, attr)`, older kernels.
#[lsm(hook = "inode_setattr")]
pub fn inode_setattr_old(ctx: LsmContext) -> i32 {
    let previous: i32 = unsafe { ctx.arg(2) };
    if previous != 0 {
        return previous;
    }
    setattr_refused(unsafe { ctx.arg(0) })
}

#[cfg(not(test))]
#[panic_handler]
fn panic(_: &core::panic::PanicInfo) -> ! {
    loop {}
}
