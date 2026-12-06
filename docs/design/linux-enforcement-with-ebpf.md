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
