// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! Tests of what eBPF support decides without a kernel: detection, offsets, device numbers.

use super::btf::{build::Builder, Btf};
use super::*;

fn fake<'a>(files: &'a [(&'a str, &'a str)]) -> impl Fn(&str) -> Option<String> + 'a {
    move |p| {
        files
            .iter()
            .find(|(k, _)| *k == p)
            .map(|(_, v)| v.to_string())
    }
}

#[test]
fn lockdown_and_lsm_lists_are_read() {
    assert_eq!(
        lockdown_mode("none [integrity] confidentiality\n").as_deref(),
        Some("integrity")
    );
    assert_eq!(lockdown_mode("garbage"), None);
    assert_eq!(
        parse_lsms("lockdown,capability,landlock,yama,apparmor,bpf\n")
            .last()
            .map(String::as_str),
        Some("bpf")
    );
    assert_eq!(kernel_version("6.8.0-51-generic"), Some((6, 8)));
    assert_eq!(kernel_version("5.14.0-570.el9.x86_64"), Some((5, 14)));
}

#[test]
fn ubuntu_without_bpf_in_lsm_is_inactive_with_the_reason() {
    let files = [
        (
            "/sys/kernel/security/lsm",
            "lockdown,capability,landlock,yama,apparmor",
        ),
        ("/proc/sys/kernel/osrelease", "6.8.0-51-generic"),
    ];
    let ks = probe(&fake(&files), &|p| p == "/sys/kernel/btf/vmlinux");
    if cfg!(feature = "ebpf") {
        assert_eq!(ks.bpf_lsm, BpfLsm::Inactive);
        assert!(ks.detail.unwrap().contains("lsm="));
    } else {
        assert_eq!(ks.bpf_lsm, BpfLsm::Unavailable);
    }
    assert!(ks.btf);
}

#[test]
fn old_kernels_and_missing_btf_are_unavailable() {
    let old = [
        ("/proc/sys/kernel/osrelease", "5.4.0-200-generic"),
        ("/sys/kernel/security/lsm", "bpf"),
    ];
    assert_eq!(probe(&fake(&old), &|_| true).bpf_lsm, BpfLsm::Unavailable);
    let new = [
        ("/proc/sys/kernel/osrelease", "6.12.0"),
        ("/sys/kernel/security/lsm", "bpf"),
    ];
    let ks = probe(&fake(&new), &|_| false);
    assert_eq!(ks.bpf_lsm, BpfLsm::Unavailable);
    assert!(ks.detail.unwrap().contains("BTF"));
}

/// A kernel's BTF with the structures the programs read, in the 6.11+ shape.
fn kernel(setattr_params: u32, ctime: &str) -> Btf {
    let mut b = Builder::new();
    let u16t = b.int("short unsigned int", 2);
    let u32t = b.int("unsigned int", 4);
    let u64t = b.int("long unsigned int", 8);
    let sb = b.structure(4, "super_block", 64, &[("s_dev", u32t, 16)]);
    let sbp = b.ptr(sb);
    let inode = b.structure(
        4,
        "inode",
        600,
        &[
            ("i_mode", u16t, 0),
            ("i_sb", sbp, 40),
            ("i_ino", u64t, 64),
            ("i_rdev", u32t, 76),
            (ctime, u64t, 96),
        ],
    );
    let ip = b.ptr(inode);
    let file = b.structure(4, "file", 200, &[("f_mode", u32t, 20), ("f_inode", ip, 32)]);
    let fp = b.ptr(file);
    b.structure(4, "linux_binprm", 300, &[("file", fp, 64)]);
    b.structure(4, "dentry", 200, &[("d_sb", sbp, 104)]);
    b.func("bpf_lsm_inode_setattr", setattr_params);
    Btf::parse(&b.finish()).unwrap()
}

#[test]
fn offsets_come_from_this_kernels_btf() {
    let o = offsets(&kernel(3, "i_ctime_sec")).unwrap();
    assert_eq!(o[c::OFF_READY as usize], 1);
    assert_eq!(o[c::OFF_BPRM_FILE as usize], 64);
    assert_eq!(o[c::OFF_FILE_INODE as usize], 32);
    assert_eq!(o[c::OFF_INODE_SB as usize], 40);
    assert_eq!(o[c::OFF_INODE_CTIME as usize], 96);
    assert_eq!(o[c::OFF_SB_DEV as usize], 16);
    assert_eq!(o[c::OFF_SETATTR_DENTRY_ARG as usize], 1);
    // Before 6.3 the dentry is the first argument; before 6.6 the field is `i_ctime`.
    let old = offsets(&kernel(2, "i_ctime")).unwrap();
    assert_eq!(old[c::OFF_SETATTR_DENTRY_ARG as usize], 0);
    assert_eq!(old[c::OFF_INODE_CTIME as usize], 96);
    // A kernel without a field the programs need: no offsets, so nothing is loaded.
    assert!(offsets(&kernel(3, "i_change")).is_err());
}

#[test]
fn stat_device_numbers_become_kernel_ones() {
    // glibc makedev(8, 17) and makedev(259, 65536).
    assert_eq!(kernel_dev_of((8 << 8) | 17), c::kernel_dev(8, 17));
    let (major, minor) = (std::hint::black_box(259u64), std::hint::black_box(65536u64));
    let big: u64 = ((major & 0xfff) << 8) | (minor & 0xff) | ((minor & !0xff) << 12);
    assert_eq!(kernel_dev_of(big), c::kernel_dev(259, 65536));
    assert_eq!(parse_dev("8:16\n"), Some(c::kernel_dev(8, 16)));
    assert_eq!(parse_dev("x"), None);
}

#[cfg(unix)]
#[test]
fn read_only_usb_disks_and_their_partitions_are_found() {
    let t = std::env::temp_dir().join(format!("mydm-ebpf-sys-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&t);
    let mk = |dev: &str, path: &str, ro: &str, parts: &[(&str, &str)]| {
        let real = t.join("devices").join(path).join(dev);
        std::fs::create_dir_all(&real).unwrap();
        std::fs::write(real.join("ro"), ro).unwrap();
        std::fs::write(real.join("dev"), "8:0").unwrap();
        for (p, d) in parts {
            std::fs::create_dir_all(real.join(p)).unwrap();
            std::fs::write(real.join(p).join("dev"), d).unwrap();
        }
        std::fs::create_dir_all(t.join("block")).unwrap();
        std::os::unix::fs::symlink(&real, t.join("block").join(dev)).unwrap();
    };
    mk(
        "sda",
        "pci0000:00/0000:00:04.0/usb1/1-1/1-1:1.0/host2/target2:0:0/2:0:0:0/block",
        "1",
        &[("sda1", "8:1")],
    );
    mk(
        "sdb",
        "pci0000:00/0000:00:04.0/usb1/1-2/1-2:1.0/host3/target3:0:0/3:0:0:0/block",
        "0",
        &[],
    );
    mk("nvme0n1", "pci0000:00/0000:00:02.0/nvme/nvme0", "1", &[]);
    let found = usb_read_only_devices(&t);
    assert_eq!(found, vec![c::kernel_dev(8, 0), c::kernel_dev(8, 1)]);
    let _ = std::fs::remove_dir_all(&t);
}

#[test]
fn without_the_programs_nothing_runs_and_feeding_is_harmless() {
    if cfg!(feature = "ebpf") {
        return;
    }
    assert!(!running());
    set_exec(ExecMode::AllowListStrict, &|_| Some(true));
    sync_read_only_usb();
}

#[test]
fn a_policy_change_decides_remembered_files_again() {
    let k = |ino| c::ExecKey {
        dev: 1,
        pad: 0,
        ino,
        ctime: 5,
    };
    let mut known = HashMap::new();
    known.insert(k(1), ("/usr/bin/tool".to_string(), true));
    known.insert(k(2), ("/home/a/gone".to_string(), false));
    known.insert(k(3), ("/opt/rewritten".to_string(), true));
    let seed = vec!["/usr/bin/tool".to_string(), "/usr/bin/sh".to_string()];
    let key_of = |p: &str| match p {
        "/usr/bin/tool" => Some(k(1)),
        "/usr/bin/sh" => Some(k(4)),
        // Written again: a new change time, so a new key; the old one goes.
        "/opt/rewritten" => Some(c::ExecKey { ctime: 9, ..k(3) }),
        _ => None,
    };
    let judge = |p: &str| Some(p != "/usr/bin/tool");
    let out = rejudge(&known, &seed, &key_of, &judge);
    assert_eq!(out.len(), 3);
    assert_eq!(out[&k(1)], ("/usr/bin/tool".to_string(), false));
    assert!(out[&k(4)].1);
    assert!(!out.contains_key(&k(3)));
    assert!(out.contains_key(&c::ExecKey { ctime: 9, ..k(3) }));
}

#[test]
fn a_verifier_log_is_cut_to_its_first_and_last_lines() {
    let mut log = String::from(
        "bprm_check_security: verifier: the BPF_PROG_LOAD syscall returned Invalid argument\n",
    );
    for i in 0..200 {
        log.push_str(&format!("{i}: (bf) r7 = r1 ; R1=ctx()\n"));
    }
    log.push_str(
        "math between trusted_ptr_ pointer and register with unbounded min value is not allowed\n",
    );
    log.push_str("processed 44 insns\n");
    let s = short_detail(&log);
    assert!(s.chars().count() <= 600, "{}", s.len());
    assert!(s.starts_with("bprm_check_security: verifier"));
    assert!(s.contains("math between trusted_ptr_"));
    assert_eq!(short_detail("short"), "short");
}
