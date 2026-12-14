// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! BPF LSM spike program (docs/design/linux-bpf-lsm-spike.md): on `bprm_check_security` it counts
//! every exec and refuses the ones started by the test UID that user space wrote into `DENY_UID`
//! (0 = refuse nothing). It reads no kernel structure, so it needs no CO-RE bindings: what the
//! spike measures is whether the kernel loads and runs a BPF LSM program at all.
#![no_std]
#![no_main]

use aya_ebpf::{
    helpers::bpf_get_current_uid_gid,
    macros::{lsm, map},
    maps::Array,
    programs::LsmContext,
};

/// Index 0: execs seen, index 1: execs refused.
#[map]
static COUNTS: Array<u64> = Array::with_max_entries(2, 0);

/// Index 0: the UID whose execs are refused.
#[map]
static DENY_UID: Array<u32> = Array::with_max_entries(1, 0);

const EPERM: i32 = 1;

#[lsm(hook = "bprm_check_security")]
pub fn bprm_check_security(ctx: LsmContext) -> i32 {
    // A non-zero return from an earlier LSM program on this hook must be kept.
    let previous: i32 = ctx.arg(1);
    if previous != 0 {
        return previous;
    }
    bump(0);
    let uid = bpf_get_current_uid_gid() as u32;
    match DENY_UID.get(0) {
        Some(&deny) if deny != 0 && deny == uid => {
            bump(1);
            -EPERM
        }
        _ => 0,
    }
}

fn bump(i: u32) {
    if let Some(p) = COUNTS.get_ptr_mut(i) {
        unsafe { *p += 1 };
    }
}

#[cfg(not(test))]
#[panic_handler]
fn panic(_: &core::panic::PanicInfo) -> ! {
    loop {}
}
