// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
//! BPF LSM spike probe (docs/design/linux-bpf-lsm-spike.md), run as root on a lab machine. It
//! prints what the kernel offers (active LSMs, `CONFIG_BPF_LSM`, BTF, lockdown, Secure Boot),
//! then loads the embedded `lsm-ebpf` program, attaches it to `bprm_check_security`, starts
//! `/bin/true` as root (must run) and as the test UID (must be refused) and prints one JSON
//! line per check. Exit code 0 means every check passed.
use std::os::unix::process::CommandExt;
use std::process::Command;

use aya::{maps::Array, programs::Lsm, Btf, Ebpf};

const TEST_UID: u32 = 4242;

fn read(path: &str) -> Option<String> {
    std::fs::read_to_string(path).ok().map(|s| s.trim().to_string())
}

fn kernel_config(key: &str) -> Option<String> {
    let release = read("/proc/sys/kernel/osrelease")?;
    let text = read(&format!("/boot/config-{release}")).or_else(|| {
        let out = Command::new("zcat").arg("/proc/config.gz").output().ok()?;
        out.status.success().then(|| String::from_utf8_lossy(&out.stdout).into_owned())
    })?;
    text.lines()
        .find_map(|l| l.strip_prefix(&format!("{key}=")).map(str::to_string))
        .or_else(|| Some("not set".into()))
}

/// Secure Boot from the EFI variable: its last byte is 1 when on. None on BIOS machines.
fn secure_boot() -> Option<bool> {
    let dir = std::fs::read_dir("/sys/firmware/efi/efivars").ok()?;
    for e in dir.flatten() {
        if e.file_name().to_string_lossy().starts_with("SecureBoot-") {
            return std::fs::read(e.path()).ok()?.last().map(|b| *b == 1);
        }
    }
    None
}

fn report(check: &str, ok: bool, detail: &str) -> bool {
    println!(
        "{{\"check\":{},\"ok\":{ok},\"detail\":{}}}",
        json(check),
        json(detail)
    );
    ok
}

fn json(s: &str) -> String {
    let mut o = String::from("\"");
    for c in s.chars() {
        match c {
            '"' => o.push_str("\\\""),
            '\\' => o.push_str("\\\\"),
            c if (c as u32) < 0x20 => o.push_str(&format!("\\u{:04x}", c as u32)),
            c => o.push(c),
        }
    }
    o.push('"');
    o
}

fn exec_as(uid: Option<u32>) -> Result<bool, String> {
    let mut cmd = Command::new("/bin/true");
    if let Some(uid) = uid {
        cmd.uid(uid).gid(uid);
    }
    match cmd.status() {
        Ok(s) => Ok(s.success()),
        Err(e) if e.raw_os_error() == Some(1) => Ok(false), // EPERM from the LSM
        Err(e) => Err(e.to_string()),
    }
}

fn main() {
    let mut all = true;
    let release = read("/proc/sys/kernel/osrelease").unwrap_or_default();
    let distro = read("/etc/os-release")
        .and_then(|t| {
            t.lines()
                .find_map(|l| l.strip_prefix("PRETTY_NAME=").map(|v| v.trim_matches('"').to_string()))
        })
        .unwrap_or_default();
    report("kernel", true, &format!("{distro}, {release}"));
    // securityfs may not be mounted (containers): then the list is unknown, not empty.
    let lsms = read("/sys/kernel/security/lsm");
    report("active LSMs", true, lsms.as_deref().unwrap_or("unknown: securityfs not mounted"));
    report(
        "CONFIG_BPF_LSM",
        true,
        &kernel_config("CONFIG_BPF_LSM").unwrap_or_else(|| "no /boot/config".into()),
    );
    let btf = std::path::Path::new("/sys/kernel/btf/vmlinux").exists();
    report("kernel BTF", true, if btf { "present" } else { "missing" });
    report(
        "lockdown",
        true,
        &read("/sys/kernel/security/lockdown").unwrap_or_else(|| "not available".into()),
    );
    report(
        "Secure Boot",
        true,
        match secure_boot() {
            Some(true) => "on",
            Some(false) => "off",
            None => "not an EFI machine",
        },
    );
    report("kernel command line", true, &read("/proc/cmdline").unwrap_or_default());
    if let Some(lsms) = &lsms {
        let bpf_active = lsms.split(',').any(|l| l == "bpf");
        all &= report(
            "bpf in the active LSM list",
            bpf_active,
            if bpf_active { "yes" } else { "no: needs lsm=...,bpf on the kernel command line" },
        );
    }

    let loaded = (|| -> Result<Ebpf, String> {
        let mut ebpf = Ebpf::load(aya::include_bytes_aligned!(env!("LSM_EBPF_OBJECT")))
            .map_err(|e| format!("load: {e}"))?;
        let btf = Btf::from_sys_fs().map_err(|e| format!("btf: {e}"))?;
        let prog: &mut Lsm = ebpf
            .program_mut("bprm_check_security")
            .ok_or("program missing")?
            .try_into()
            .map_err(|e| format!("{e}"))?;
        prog.load("bprm_check_security", &btf)
            .map_err(|e| format!("verifier: {e}"))?;
        prog.attach().map_err(|e| format!("attach: {e}"))?;
        Ok(ebpf)
    })();
    let mut ebpf = match loaded {
        Ok(e) => {
            report("program loaded and attached", true, "bprm_check_security");
            e
        }
        Err(e) => {
            report("program loaded and attached", false, &e);
            std::process::exit(1);
        }
    };
    {
        let mut deny: Array<_, u32> =
            Array::try_from(ebpf.map_mut("DENY_UID").expect("map")).expect("array");
        deny.set(0, &TEST_UID, 0).expect("set deny uid");
    }
    match exec_as(None) {
        Ok(ran) => all &= report("root exec allowed", ran, "/bin/true as root"),
        Err(e) => all &= report("root exec allowed", false, &e),
    }
    match exec_as(Some(TEST_UID)) {
        Ok(ran) => all &= report("test UID exec refused", !ran, &format!("/bin/true as uid {TEST_UID}")),
        Err(e) => all &= report("test UID exec refused", false, &e),
    }
    let counts: Array<_, u64> = Array::try_from(ebpf.map("COUNTS").expect("map")).expect("array");
    let seen = counts.get(&0, 0).unwrap_or(0);
    let refused = counts.get(&1, 0).unwrap_or(0);
    all &= report(
        "program ran on every exec",
        seen >= 2 && refused >= 1,
        &format!("{seen} execs seen, {refused} refused"),
    );
    drop(ebpf); // detaches: the test UID may run programs again
    match exec_as(Some(TEST_UID)) {
        Ok(ran) => all &= report("detached on exit", ran, "test UID runs /bin/true again"),
        Err(e) => all &= report("detached on exit", false, &e),
    }
    std::process::exit(if all { 0 } else { 1 });
}
