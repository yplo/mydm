# Linux enforcement with eBPF

Design of one part of MyDM (moved from `PLAN.md` on 4 Dec 2026). The order in which work is done is in [`PLAN.md`](../../PLAN.md); the open work items, with checkboxes, are in [`TODO.md`](../../TODO.md).


Where the kernel supports it, the Linux agent enforces and monitors through eBPF programs loaded into the kernel, written in Rust with the Aya framework (no C toolchain, one build for many kernels through BTF). Each feature falls back to a standard kernel interface when eBPF isn't available, so nothing depends on it.

| Feature | eBPF approach | Fallback |
| --- | --- | --- |
| App allow and block lists | BPF LSM hook on program execution checks each binary against the policy (by file hash where the kernel provides it, otherwise by file identity with a hash cache); denied runs are blocked in the kernel | fanotify execution permission events handled by the agent |
| USB storage read-only | BPF LSM hook on file writes refuses writes to removable-media mounts | Mount removable media read-only |
| USB device allow lists | Not suitable: device authorization stays with the kernel's USB authorization interface | n/a |
| Per-app network rules and connection inventory | cgroup socket hooks see which program connects where, and can block connections per app or per destination | nftables rules (not per app) |
| Process and file activity monitoring | Tracepoints for program starts and for changes to sensitive files (`/etc/sudoers`, SSH keys, agent config), filtered in the kernel and streamed through a ring buffer | auditd rules |
| Agent self-protection | BPF LSM hooks refuse attempts to kill or trace the agent and to change its files, except by the agent itself or a signed upgrade | systemd restarts the agent; file integrity checks on every start |

**Requirements and detection:**

- eBPF monitoring needs a kernel with BTF type information (Ubuntu 20.10+ and RHEL 8.2+ kernels have it).
- Blocking through BPF LSM needs kernel 5.7 or later, built with BPF LSM support and with `bpf` in the active security modules list. A policy option lets the agent add it to the boot settings, which takes effect after the next restart.
- At start-up the agent detects what the kernel supports, uses the best option for each feature, and reports it in the inventory (for example "eBPF: yes, BPF LSM: off, app control via fanotify").

**Care points:**

- **Performance:** events are filtered in the kernel and rate-limited, so only matching events reach the agent.
- **Kernel variety:** the verifier differs between kernel versions; the CI tests every program on each supported distribution kernel (Ubuntu LTS, RHEL 9 family) in the VMware lab, with Secure Boot on and off.
- **Root can still unload:** a root user can remove eBPF programs, so self-protection raises the bar rather than making the agent untouchable; removal is detected and reported.
- **Privacy:** activity monitoring is off by default and turned on per group; only the event types the policy names are collected.
- **Configurable:** every eBPF feature can be turned on, set to audit or turned off per group (`linux_ebpf` settings).

## Build spec: eBPF foundation, USB write blocking and exec control

Status: approved by the owner 21 Dec 2026. Security path: programs loaded into the kernel. Branch `feature/linux-ebpf` (after `feature/usb-control`). Builds on the [spike](linux-bpf-lsm-spike.md). Per-app network rules and connection inventory, activity monitoring and agent self-protection come later, each with its own spec.

**Build.** A crate `agent/mdm-ebpf` (Aya, `#![no_std]`, built with nightly Rust and `bpf-linker` in a container step of both CIs, as the spike does); the objects go into `agent/mdm-agent` as bytes behind the cargo feature `ebpf` (on for Linux release builds). The agent itself stays on stable Rust; a build without the objects reports every eBPF control `unsupported`.

**Detection** (at start and daily): BTF present, `bpf` in `/sys/kernel/security/lsm`, lockdown mode, kernel version; then each program is attached and proven to fire (a counter that moves on a test it triggers itself) before it is counted as working. The spike showed an attach that succeeds and never runs. Reported in a new optional inventory section `kernel_security` `{lsms, btf, lockdown, bpf_lsm: active|inactive|unavailable, controls: [{name, mechanism ebpf|fanotify|udev|none, state}]}`.

**USB write blocking** (`desktop.usb_control@1` read-only storage): an LSM program on `file_permission`, `file_open`, `file_ioctl` and the inode create, rename, unlink and setattr hooks refuses writes to the block devices in a map the agent fills (the read-only USB disks and their partitions, by device number) and refuses `BLKROSET` back to writable on them. Without BPF LSM the udev rule and `BLKROSET` alone do it.

**Exec control** (`desktop.app_control@1`, new optional field `enforcement.linux` `auto|fanotify|bpf_lsm`, absent = `fanotify`, today's behaviour): an LSM program on `bprm_check_security` looks the file up in a verdict map keyed by device, inode and change time, filled by the agent from its decisions; a blocked file is refused in the kernel, without waiting for user space, so blocks hold while the watcher is busy or gone and on mounts fanotify doesn't mark. With `auto` fanotify still decides files not yet in the map; with `bpf_lsm` alone, a file not in the map is refused in allow-list mode (the person is told and can try again once the agent has decided, usually under a second) and allowed in block-list mode. Agents that don't know the field use fanotify.

**Turning BPF LSM on** (Ubuntu needs `bpf` added to `lsm=` and a restart): a new optional field `desktop.app_control@1` `ebpf_boot: false`; on, the agent adds `bpf` to the kernel command line keeping every module already listed in order, and the restart waits for business hours (`schedule::check`). Never done without the field. Undo takes it out again at the next allowed restart.

**Rules.** A program is unloaded and the control falls back when its self-test fails; a kernel the programs fail to verify on reports `unsupported`, never `failed`; every map has a size limit; the agent's own files and the dynamic loader are never refused (as app control today).

**Lab:** the exit test of phase 6 on `mdm-ubuntu` (BPF LSM turned on through `ebpf_boot`) and `mdm-rocky` (on by default): an unlisted program refused by eBPF alone and by fanotify alone, a read-only USB stick (QEMU on `mdm-labhost`) refusing writes with and without BPF LSM. Ran 23 Dec 2026 under QEMU (`server/deploy/lab-ebpf-test.py`): Ubuntu 12/12, Rocky 12/12. What the verifier refused on the way: field offsets read from BTF had to be masked (`& 0xffff`) before pointer arithmetic, and `inode_setattr` changed its arguments between kernels, so each shape has its own program and the agent attaches the one the kernel's BTF names.

### As built

Branch `feature/linux-ebpf` (22 Dec 2026; security path, owner's review needed).

- **Crates.** `agent/mdm-ebpf` (its own workspace, `#![no_std]`, Aya; `build.sh` builds it with nightly and `bpf-linker` in a container into `agent/dist/mdm-ebpf.o`) and `agent/mdm-ebpf-common` (map names, slots, keys; a member of the server workspace). `agent/packaging/build-linux.sh` builds the agent with the feature `ebpf` when that object exists, for x86_64 and aarch64 only.
- **No CO-RE in Rust.** The programs read kernel structures with `bpf_probe_read_kernel` at offsets the agent reads from the running kernel's BTF before attaching (`agent/mdm-agent/src/ebpf/btf.rs`, `ebpf::offsets`): `linux_binprm.file`, `file.f_inode`/`f_mode`, `inode.i_mode`/`i_ino`/`i_sb`/`i_rdev` and its change time (`i_ctime`, `__i_ctime` from 6.6, `i_ctime_sec` from 6.11), `super_block.s_dev`, `dentry.d_sb`, and whether `inode_setattr` has the 6.3 `idmap` argument. A missing field means nothing is loaded. Until the agent writes them, every program allows everything.
- **Self-test** (`ebpf/engine.rs`): after attaching, the agent runs a program, writes, renames, chmods and removes a file and makes an ioctl; a program whose counter didn't move makes the agent drop them all (`running()` stays false).
- **Exec control.** Mapping of `enforcement.linux` (owner, 22 Dec 2026: "Prioritise ebpf where available, fallback to linux apis where not available"): `auto` and `ebpf` = the kernel refuses what app control decided and fanotify decides the rest (permission events), or fanotify alone where the programs don't run; `fanotify` = fanotify only; `ebpf_only` = in allow-list mode a file not decided yet is refused, fanotify only notifies so the agent decides it for the next try. The kernel remembers only the policy's own answer (`Config::kernel_verdict`): never an exception (it ends) or quiet reporting and developer builds (they depend on the start). When the policy changes, every remembered file is decided again by its path (`ebpf::rejudge`), and before an eBPF-only allow list starts refusing, the system's program folders are decided first (`ebpf::seed_paths`), so the map never starts empty. The agent's own program is never refused.
- **USB write blocking.** The agent fills `RO_DEVICES` from the kernel's own read-only flags of disks on a USB bus (`ebpf::usb_read_only_devices`) after each round, each USB rescan and shortly after each block-device event (udev marks the disk read-only after the event). The programs refuse opening for writing, writes, file creation, rename, unlink and attribute changes on those disks and `BLKROSET` on them.
- **Boot** (`ebpf/boot.rs`): `linux.ebpf_boot` writes `/etc/default/grub.d/90-mydm-ebpf.cfg` and runs `update-grub` (Debian, Ubuntu) or `grubby --args` (Red Hat family), recorded first in `ebpf-boot.json`, then asks the update schedule for a restart. Turned off, it takes the argument out; the next restart applies.
- **Inventory** `kernel_security`: `lsms`, `btf`, `lockdown`, `kernel`, `bpf_lsm` (`active` only after the self-test), `detail` (why not), and `controls` (`app_control_exec`, `usb_write_block` with their mechanism).
- **Not yet:** a ring buffer to tell the person at once about a refusal by eBPF alone (the refusal reaches the agent through fanotify's notification), and the CI step that builds `mdm-ebpf.o` for release packages.
