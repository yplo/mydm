# Virtual machine guests: detection, guest tools and serial console

Design of one part of MyDM. Status: asked for by the owner on 13 Dec 2026, built on `feature/vm-guest` as contract §49 (additive in v1). Security path: the agent installs packages by itself and changes how a machine starts, so the owner reviewed it; approved and merged on 15 Dec 2026. The open work is in [`TODO.md`](../../TODO.md).

<!-- toc:begin -->
**Contents**

- [What it does](#what-it-does)
- [Which host](#which-host)
- [Guest tools on Linux](#guest-tools-on-linux)
- [Guest tools on Windows](#guest-tools-on-windows)
- [Serial console](#serial-console)
- [Network installs](#network-installs)
- [What else can break](#what-else-can-break)
- [Not in this step](#not-in-this-step)
- [Lab run](#lab-run)
<!-- toc:end -->

## What it does

1. The agent finds out whether it runs on a physical PC, in a virtual machine or in a container, and on which host.
2. On a virtual machine it installs that host's guest tools, when a policy says so.
3. It gives a machine a console on a serial port, when a policy says so, so Proxmox VE's xterm.js console and `qm terminal` work, also for the boot menu and an emergency shell.

Nothing is installed or changed without a setting in a policy. Detection is read-only.

## Which host

| Host | How it is recognised | Guest tools on Linux | Guest tools on Windows |
| --- | --- | --- | --- |
| Proxmox VE, KVM, QEMU | vendor `QEMU`, or KVM's processor signature | `qemu-guest-agent` | tracked app RedHat.VirtIO (winget: drivers and the QEMU guest agent) |
| VMware ESXi, vSphere, Workstation | vendor `VMware` | `open-vm-tools`, with a desktop also `open-vm-tools-desktop` | tracked app VMware Tools (Chocolatey `vmware-tools`, or an upload) |
| Hyper-V, Azure | vendor Microsoft and product `Virtual Machine` | `hyperv-daemons`, on Ubuntu `linux-cloud-tools-…` | built into Windows |
| VirtualBox | vendor `innotek` or product `VirtualBox` | Guest Additions of Debian's, Ubuntu's and SUSE's repositories | tracked app Guest Additions |
| LXC, Docker, Podman, WSL | `systemd-detect-virt`, container marks | nothing to install: they share the host's kernel | — |
| Xen, Amazon EC2, Google Cloud | vendor names | reported only | reported only |

ESXi and Workstation look the same from inside, so both are "VMware". Proxmox VE looks like any KVM host unless the machine uses Proxmox's own UEFI firmware, so the console says KVM and shows the product name beside it.

## Guest tools on Linux

`linux.vm_guest_tools@1` uses the recipes of [automatic setup](dependency-checks-and-automatic-setup.md#build-spec-step-2) (contract §48): a fixed list in the agent, packages from the distribution, never a name from a policy. It follows its own setting instead of `mdm.device_setup@1`, because adding this setting is the decision to have the tools. Its mode is therefore `auto` unless the admin picks `approve` or `report`. The schedule, the retries, the removal of packages the agent installed and the refusal on image-built systems are those of automatic setup.

The QEMU guest agent needs the host's option **QEMU Guest Agent**, which adds a virtio channel to the machine. Without it the package is installed, the service waits, and the setting says what to turn on.

## Guest tools on Windows

Windows has no package repository to rely on, so the tools are tracked apps like any other: a feed, quarantine, approval, rollout, download from MyDM. What is new is where they go. `windows.vm_guest_app@1` has the fields of `desktop.applications@1` and `environments`, the hosts it is for. Any other PC neither downloads nor installs it and counts as compliant, so one policy serves laptops and virtual machines. **Add to policy → Virtual machines only** makes the setting; the host comes from the package (`mdm_core::virtualization::suggested_environment`).

A new setting type, not a field in `desktop.applications@1`: an older agent would ignore the field and install VMware Tools on every laptop. As a new type it reports it unsupported, which counts as compliant.

## Serial console

`desktop.serial_console@1`. The kernel's messages go to the screen and to the port; the last `console=` is the main one and also gets the service messages, the emergency shell and an encrypted drive's passphrase question. The default `auto` makes that the serial port, except where the system drive is encrypted: there the question stays on the screen, where people look for it.

| System | Boot menu and kernel | Sign-in prompt |
| --- | --- | --- |
| Debian, Ubuntu | `/etc/default/grub.d/90-mydm-serial.cfg`, then `update-grub` | `serial-getty@ttyS0` |
| RHEL, Rocky, Fedora | `grubby` for the kernel, a marked block in `/etc/default/grub` for the menu, then `grub2-mkconfig` | the same |
| SUSE | a marked block in `/etc/default/grub`, then `grub2-mkconfig` | the same |
| Other Linux, image-built systems | left alone and reported unsupported | the same |
| Windows | `bcdedit`: Emergency Management Services for the boot manager and Windows | Special Administration Console where it is installed |

```mermaid
flowchart TD
    A[Round applies the setting] --> B{Container, or a physical PC<br/>with virtual machines only}
    B -- yes --> C[Compliant, nothing changed,<br/>earlier changes undone]
    B -- no --> D{Serial port there}
    D -- no --> E[Unsupported, says how to add one]
    D -- yes --> F{Start-up the agent can change}
    F -- no --> G[Linux: sign-in prompt only<br/>Windows with BitLocker: nothing]
    F -- yes --> H[Write, build the GRUB menu or set the boot configuration]
    H -- failed --> I[Everything put back, failed]
    H -- done --> J[Sign-in prompt now,<br/>boot menu and messages at the next restart]
```

Decisions behind it:

- **The agent never restarts the machine for this.** The prompt works at once, the rest comes with the next restart.
- **GRUB's own tools write GRUB's files.** The stub on a Red Hat family's EFI partition is never overwritten; only RHEL 8 keeps the real menu there, recognised by its content.
- **`grubby` replaces every `console=` argument.** The earlier ones are recorded and put back on removal.
- **BitLocker:** a changed boot configuration can make BitLocker ask for the recovery key at the next start. While it protects the Windows drive, the agent changes nothing, and it says so.
- **`bcdedit` answers in the display language.** The agent compares what it read after its change with what it reads now, never with a word such as "Yes".
- **Who may use it:** whoever opens the machine's console on the host gets a sign-in prompt, as on its screen. No account, password or automatic sign-in is added.

## Network installs

A boot profile's **Serial console** puts the Linux installer's messages on the first serial port and leaves the console on in the installed system ([guide](../NETBOOT.md#serial-console)). GRUB's own menu on the port comes with the setting above.

## What else can break

- The QEMU guest agent lets the host's administrators run commands in the machine, as VMware's guest operations do with an account. An organization that doesn't run its own hosts may not want that: use mode `report`.
- Network or disk drivers in guest tools can interrupt the connection for a moment while they install. The agent keeps what it has downloaded and goes on at the next round.

## Not in this step

- Windows PE on Proxmox VE sees no virtio disk or network card: install Windows with SATA and e1000, then let the policy add the drivers.
- Guest tools on FreeBSD, and systemd-boot's kernel arguments.
- Cloud agents (Amazon SSM, Google guest agent, Azure's Linux agent).

## Lab run

Lab run on KVM set up as Proxmox VE does it (13 Dec 2026, `server/deploy/lab-vm-guest-test.py`: a virtio channel for the guest agent, a serial port as a socket): Ubuntu 24.04 (BIOS) and Rocky 10 (UEFI) 35/35: detection, the QEMU guest agent installed and answering the host, the sign-in prompt on the port before any restart, GRUB, the kernel's console and the prompt after one, drift put back, and everything undone when the settings are dropped. VMware Workstation 26 (14 Dec 2026, `server/deploy/lab-vmware-guest-test.py`: a snapshot first, the serial port as a file, reverted afterwards): Ubuntu 24.04 17/17 (open-vm-tools installed, VMware sees it, the sign-in prompt, GRUB, the kernel's console and the prompt on the port, open-vm-tools removed and every value back) and Windows 11 10/11 (detection with COM1, VMware Tools 11.3.5 installed from the content store, the KVM package left alone, EMS on and the boot manager on the port, compliant after the restart, VMware Tools removed, EMS off again); the one miss was the test's own check, since Workstation 26's `vmrun` says `installed` for running tools. That run found that the agent could not uninstall an EXE, so an EXE that only wraps an MSI (VMware Tools, most WiX and InstallShield bundles of one MSI) is now removed through the product code of its Apps and features entry (`plugins/applications.rs` `exe_msi_code`: only an entry with `WindowsInstaller` = 1 and a well-formed `{GUID}`). Hyper-V on Windows 11 (25 Dec 2026, `server/deploy/lab-hyperv-guest-test.py`: Generation 2 VMs with Secure Boot on the Default Switch, COM1 on a named pipe, made from the cloud images and deleted afterwards): Ubuntu 24.04 and Rocky 10 36/36 (detection with the port, the Hyper-V daemons installed and running, Hyper-V reading the machine's addresses through its key-value exchange, the sign-in prompt, GRUB, the kernel's console and the prompt after a restart, drift put back, the daemons removed and every value back). The first runs found three faults in the agent, all fixed: the daemons are bound to their vmbus devices, which systemd sees only after udev has gone over them with the package's new rules, so the start failed until a restart (the plugin now runs `udevadm trigger` and `settle` first); Ubuntu's `hv_kvp_daemon` runs only with the running kernel's tools, and `linux-cloud-tools-virtual` brought the newest kernel's together with that whole kernel (the recipe is now `linux-cloud-tools-common` and `linux-cloud-tools-<uname -r>`, `Recipe::kernel`, and counts as present only with them, so a kernel update brings them again); and removal was refused because of what came with the packages (now recorded as the agent's too, except kernels and rpm's `gpg-pubkey` entries for imported keys). Not run: LXC and Windows with RedHat.VirtIO. Two things it showed: Rocky's cloud image already has the guest agent, which the agent then leaves in place (it never removes what it didn't install), and `quiet` on Ubuntu's kernel command line hides the kernel's notices on the port; the setting keeps `quiet`, since how much a start shows is the admin's choice.
