# Linux BPF LSM spike

Phase 0 spike of [`PLAN.md`](../../PLAN.md) ("BPF LSM availability and an Aya test program on Ubuntu LTS and RHEL 9 kernels, Secure Boot on and off"), run 14 Dec 2026. eBPF controls are planned for the Linux agent (USB control, app control at exec); today app control uses fanotify ([app control](application-allow-and-block-lists-app-control.md)). The open work items, with checkboxes, are in [`TODO.md`](../../TODO.md).

<!-- toc:begin -->
**Contents**

- [How it was tested](#how-it-was-tested)
- [Results](#results)
- [What this means for the agent](#what-this-means-for-the-agent)
- [Running it again](#running-it-again)
<!-- toc:end -->

## How it was tested

`agent/spikes/bpf-lsm/` is a workspace of its own (not part of `server/`):

- `lsm-ebpf`: an Aya program (`aya-ebpf` 0.3) on the LSM hook `bprm_check_security`. It counts every exec and returns `-EPERM` when the caller's UID is the one user space put in a map. It keeps a refusal from an earlier BPF LSM program, and it reads no kernel structure, so it needs no CO-RE bindings.
- `lsm-probe`: a static musl program (`aya` 0.16) with the BPF object built in. It prints the active LSMs, `CONFIG_BPF_LSM`, kernel BTF, lockdown, Secure Boot and the kernel command line. Then it loads and attaches the program, starts `/bin/true` as root (must run) and as UID 4242 (must be refused), reads the counters, and detaches. It prints one JSON line per check and exits 0 when all pass.
- `build.sh` builds both in a `rust:1-bookworm` container: nightly Rust with `rust-src` for the BPF target, and `bpf-linker` 0.13 linked against LLVM 23 from apt.llvm.org, the LLVM of current nightly rustc. It needs no internet on the device.

Machines: the lab VMs `mdm-ubuntu` and `mdm-rocky` (BIOS, so no Secure Boot), and throwaway UEFI VMs with Secure Boot on, made from the cloud images (`FIRMWARE=efi SECURE_BOOT=1 sh server/deploy/lab-vm.sh …`). The kernel command line was changed only on snapshots or throwaway VMs.

## Results

| Machine | Kernel | Secure Boot, lockdown | `bpf` active by default | Program loads and attaches | Refuses the test UID's exec |
| --- | --- | --- | --- | --- | --- |
| Ubuntu 24.04.4 (`mdm-ubuntu`) | 6.8.0-155-generic | off (BIOS), none | no | yes | **no: never runs** (0 execs seen) |
| Same, `lsm=…,bpf` added | 6.8.0-155-generic | off (BIOS), none | yes | yes | yes |
| Ubuntu 24.04.5 cloud image | 6.8.0-147-generic | on, integrity | no | yes | **no: never runs** |
| Same, `lsm=…,bpf` added | 6.8.0-147-generic | on, integrity | yes | yes | yes |
| Rocky 9.9 (`mdm-rocky`), SELinux enforcing | 5.14.0-741.22.1.el9_9 | off (BIOS), none | **yes** | yes | yes |
| Rocky 9.9 cloud image, SELinux enforcing | 5.14.0-741.22.1.el9_9 | on, integrity | **yes** | yes | yes |
| WSL 2 (Podman machine) | 6.18.58.1-microsoft | none | yes | yes | yes |

Every kernel has `CONFIG_BPF_LSM=y` and BTF in `/sys/kernel/btf/vmlinux`. Secure Boot and its integrity lockdown change nothing: an unsigned BPF LSM program loads, attaches and enforces. Only confidentiality lockdown, which no default setup uses, limits what BPF programs may read.

**Pass, with one condition.** BPF LSM works on both families with Secure Boot on and off. On RHEL 9 (Rocky 9.9) it is on by default, which corrects the earlier note in AGENTS.md that it was off there. On Ubuntu 24.04 it is built in but not in the active LSM list, so it needs `lsm=` on the kernel command line and a reboot.

## What this means for the agent

- **Never trust a successful attach.** On Ubuntu the program loaded and attached without an error and then never ran. Before relying on a BPF LSM program, the agent must find `bpf` in `/sys/kernel/security/lsm`, then confirm the program fires (a counter that moves) and report the control `unsupported` otherwise. Report it as `unsupported`, never `failed` (rule 5).
- **Turning it on is a boot change.** Adding `bpf` to `lsm=` (keeping every LSM already listed, in order) and rebooting is the kind of system change the automatic setup ([dependency checks and automatic setup](dependency-checks-and-automatic-setup.md)) keeps out of its recipes: it changes how a machine starts. If a later feature needs it, it is an explicit admin choice with a restart that waits for business hours, not a silent step.
- **fanotify stays the default for app control**, since it works on every kernel without a reboot. BPF LSM is an addition where it is active (RHEL 9 and its rebuilds out of the box; Ubuntu after the admin turns it on), for hooks fanotify doesn't have, such as `file_open` on devices for USB control or `socket_connect`.
- **Toolchain:** the agent's BPF objects need nightly Rust and a `bpf-linker` that matches nightly's LLVM. They should be built in CI as a separate step and embedded as bytes in the stable agent build, the way `lsm-probe` embeds `lsm-ebpf`. The agent itself stays on stable Rust.

## Running it again

```sh
sh agent/spikes/bpf-lsm/build.sh          # in the Podman machine; writes agent/spikes/bpf-lsm/dist/lsm-probe
cat agent/spikes/bpf-lsm/dist/lsm-probe | ssh -i .lab/vm_ed25519 lab@<vm> 'cat > /tmp/p && chmod +x /tmp/p && sudo /tmp/p'
```

On Ubuntu, `bpf` is added with a file in `/etc/default/grub.d/` that appends `lsm=lockdown,capability,landlock,yama,apparmor,bpf` to `GRUB_CMDLINE_LINUX_DEFAULT`, then `update-grub` and a reboot. Check the current list first and keep its order.
