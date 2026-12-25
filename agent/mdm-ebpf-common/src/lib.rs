// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! What the kernel programs of `agent/mdm-ebpf` and the agent that loads them agree on: map names,
//! the slots of the configuration and counter arrays, and the keys of the two maps the agent fills
//! (docs/design/linux-enforcement-with-ebpf.md, "Build spec"). `no_std`, no dependencies, so the
//! BPF build and the agent's stable build both use it.
//!
//! The programs read kernel structures through `bpf_probe_read_kernel` at offsets the agent works
//! out from the running kernel's BTF (`/sys/kernel/btf/vmlinux`) and writes into [`OFFSETS`] before
//! it attaches anything: Rust has no CO-RE field relocations, and the fields moved between kernels
//! (`inode.i_ctime` became `__i_ctime` in 6.6 and `i_ctime_sec` in 6.11).
#![no_std]

/// Configuration array (`Array<u64>`), written by the agent before attaching.
pub const OFFSETS: &str = "OFFSETS";
/// Counters (`Array<u64>`): one per program, moved on every call (the self-test), and refusals.
pub const COUNTS: &str = "COUNTS";
/// Exec verdicts (`HashMap<ExecKey, u8>`).
pub const EXEC_VERDICTS: &str = "EXEC_VERDICTS";
/// Exec mode (`Array<u32>`, one slot): one of the `EXEC_*` values.
pub const EXEC_MODE: &str = "EXEC_MODE";
/// Read-only block devices (`HashMap<u32, u8>`), by the kernel's `dev_t`.
pub const RO_DEVICES: &str = "RO_DEVICES";

/// Size limits of the maps (the rules: every map has one).
pub const MAX_EXEC_VERDICTS: u32 = 65_536;
pub const MAX_RO_DEVICES: u32 = 1_024;

// Slots of OFFSETS. A zero `OFF_READY` means the agent hasn't written them: every program then
// lets everything through.
pub const OFF_READY: u32 = 0;
pub const OFF_BPRM_FILE: u32 = 1;
pub const OFF_FILE_INODE: u32 = 2;
pub const OFF_FILE_MODE: u32 = 3;
pub const OFF_INODE_MODE: u32 = 4;
pub const OFF_INODE_INO: u32 = 5;
pub const OFF_INODE_SB: u32 = 6;
pub const OFF_INODE_RDEV: u32 = 7;
pub const OFF_INODE_CTIME: u32 = 8;
pub const OFF_SB_DEV: u32 = 9;
pub const OFF_DENTRY_SB: u32 = 10;
/// Which argument of `inode_setattr` is the dentry: 0 before kernel 6.3, 1 since (`mnt_idmap`).
pub const OFF_SETATTR_DENTRY_ARG: u32 = 11;
/// The agent's own exec key is allowed by itself (dev, ino), whatever the map holds.
pub const OFF_AGENT_DEV: u32 = 12;
pub const OFF_AGENT_INO: u32 = 13;
pub const OFFSET_SLOTS: u32 = 16;
/// The largest field offset the programs read at (a mask: the verifier needs the offset bounded).
pub const MAX_FIELD_OFFSET: u64 = 0xffff;

// Slots of COUNTS: calls per program, then refusals per control.
pub const C_BPRM: u32 = 0;
pub const C_FILE_PERMISSION: u32 = 1;
pub const C_FILE_OPEN: u32 = 2;
pub const C_FILE_IOCTL: u32 = 3;
pub const C_INODE_CREATE: u32 = 4;
pub const C_INODE_RENAME: u32 = 5;
pub const C_INODE_UNLINK: u32 = 6;
pub const C_INODE_SETATTR: u32 = 7;
pub const C_EXEC_REFUSED: u32 = 8;
pub const C_WRITE_REFUSED: u32 = 9;
pub const COUNT_SLOTS: u32 = 16;

/// Exec control off: every program runs (the map is ignored).
pub const EXEC_OFF: u32 = 0;
/// Block list: only files with a `VERDICT_BLOCK` entry are refused.
pub const EXEC_BLOCK_LIST: u32 = 1;
/// Allow list, fanotify still decides files without an entry (`enforcement.linux` = `auto`).
pub const EXEC_ALLOW_LIST_SHARED: u32 = 2;
/// Allow list, eBPF alone: a file without an entry is refused (`bpf_lsm`).
pub const EXEC_ALLOW_LIST_STRICT: u32 = 3;

pub const VERDICT_ALLOW: u8 = 1;
pub const VERDICT_BLOCK: u8 = 2;

/// A program file as the kernel sees it: its file system's device (the kernel's `dev_t`, major in
/// the high 12 bits, minor in the low 20), inode number and change time in seconds. A file written
/// again gets a new change time, so an old verdict never covers new content.
#[repr(C)]
#[derive(Clone, Copy, Debug, PartialEq, Eq, Hash)]
pub struct ExecKey {
    pub dev: u32,
    pub pad: u32,
    pub ino: u64,
    pub ctime: i64,
}

/// The kernel's `dev_t` (`MKDEV`) from a major and minor number.
pub const fn kernel_dev(major: u32, minor: u32) -> u32 {
    (major << 20) | (minor & 0xfffff)
}

/// `BLKROSET` (`_IO(0x12, 93)`).
pub const BLKROSET: u32 = 0x125d;
/// `MAY_WRITE` of `file_permission`'s mask.
pub const MAY_WRITE: u32 = 2;
/// `FMODE_WRITE` of `file.f_mode`.
pub const FMODE_WRITE: u32 = 2;
/// `S_IFMT` and `S_IFBLK` of `inode.i_mode`.
pub const S_IFMT: u16 = 0o170000;
pub const S_IFBLK: u16 = 0o060000;
pub const EPERM: i32 = 1;
pub const EROFS: i32 = 30;

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn kernel_dev_matches_mkdev() {
        assert_eq!(kernel_dev(8, 16), (8 << 20) | 16);
        assert_eq!(kernel_dev(259, 3), 0x1030_0003);
    }

    #[test]
    fn exec_key_has_no_hidden_padding() {
        assert_eq!(core::mem::size_of::<ExecKey>(), 24);
    }
}
