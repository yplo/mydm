# mdm-ebpf: the agent's BPF LSM programs

The Linux agent's programs that run in the kernel (docs/design/linux-enforcement-with-ebpf.md): exec control on `bprm_check_security`, and write blocking for read-only USB disks on `file_permission`, `file_open`, `file_ioctl` (`BLKROSET`) and `inode_create`, `inode_rename`, `inode_unlink` and `inode_setattr`. Written in Rust with Aya, `#![no_std]`, in its own workspace because it needs nightly Rust and `bpf-linker`.

They read kernel structures at offsets the agent finds in the running kernel's BTF and writes into the `OFFSETS` map before attaching; until then every program allows everything. Every program moves its counter in `COUNTS` on each call, so the agent can prove it runs, and keeps a refusal of an earlier program on the same hook. Map names and layout are in [`mdm-ebpf-common`](../mdm-ebpf-common/README.md); the loader is `agent/mdm-agent/src/ebpf/`.

Security path: programs loaded into the kernel. Changes need the owner's review.

<!-- toc:begin -->
**Contents**

- [Build](#build)
- [Modules](#modules)
<!-- toc:end -->

## Build

From the repository root, with podman (or `PODMAN=docker`), behind the build lock:

```sh
sh agent/mdm-ebpf/build.sh
```

It writes `agent/dist/mdm-ebpf.o`. `agent/packaging/build-linux.sh` then builds the agent with the cargo feature `ebpf` for x86_64 and aarch64 (`MDM_EBPF_OBJECT` names another object).

## Modules

<!-- modules:begin -->
| File | What it holds |
| --- | --- |
| `src/main.rs` | The agent's BPF LSM programs (docs/design/linux-enforcement-with-ebpf.md, "Build spec"): exec control on `bprm_check_security`, and USB write blocking on the file and inode hooks. |
| `build-in-container.sh` | Builds the BPF LSM programs into agent/dist/mdm-ebpf.o inside a docker.io/library/rust:1-bookworm container: build.sh starts one on a PC, CI jobs run in that image already. |
| `build.sh` | Builds the agent's BPF LSM programs (docs/design/linux-enforcement-with-ebpf.md) with nightly Rust and bpf-linker in a rust container, into agent/dist/mdm-ebpf.o. agent/packaging's Linux build then embeds it (cargo feature `ebpf`). |
<!-- modules:end -->
