# Lab setup

How the test lab on the development PC is set up: the Podman machine with PostgreSQL and the lab server, the VMware lab VMs, the Android emulator and the container, load and Yocto tests. The rules for using it (one heavy job at a time, build limits, the lab queue, cleaning up after a run) are in [`AGENTS.md`](../AGENTS.md) §5 and rule 3; lab machine addresses and gotchas that change often are in [`MEMORY.md`](../MEMORY.md). Each feature's own lab script and its last result are named in [`BUILD-NOTES.md`](BUILD-NOTES.md) and the user guides.

<!-- toc:begin -->
**Contents**

- [Folders on E:](#folders-on-e)
- [Podman and PostgreSQL](#podman-and-postgresql)
- [Lab server](#lab-server)
- [VMware lab VMs](#vmware-lab-vms)
  - [Windows VMs](#windows-vms)
  - [Linux VMs from cloud images](#linux-vms-from-cloud-images)
  - [Linux lab VMs mdm-ubuntu and mdm-rocky, rebuilt by PXE](#linux-lab-vms-mdm-ubuntu-and-mdm-rocky-rebuilt-by-pxe)
  - [Windows 7 and 8.1 VMs](#windows-7-and-81-vms)
- [Android emulator](#android-emulator)
- [Container and load tests](#container-and-load-tests)
- [Pictures for the guides](#pictures-for-the-guides)
- [Yocto Project images](#yocto-project-images)
<!-- toc:end -->

## Folders on E:

MyDM's folders live on the NVMe disk E: (`E:\Development\mydm`, its `mydm-*` worktrees and `mydm-lab`), so MyDM keeps working when the USB disk F: drops out, which it did from 20 Dec 2026 on. They were moved there by `E:\Tools\dev-switch\move-mydm-to-e.ps1` (outside git) on 30 Dec 2026:

- Each folder was copied add-only to E: (nothing on E: deleted or overwritten by an older file), the worktrees were pointed at E: with `git worktree repair`, and F:'s folder was renamed to `<name>.f-old` and replaced by a junction to E:. Old `F:\Development\mydm…` paths still work while F: is in; they stop when it is out, so start everything from E: paths.

The move (30 Dec 2026) waited for the Podman machine: processes in it whose working folder was on F: (its keep-alive, started from `F:\Development\mydm`, and `sync` calls stuck in state `D` since F:'s controller errors) kept the folder in use, and only `podman machine stop` and `start` cleared them. Start the machine from a folder on E: (`Set-Location E:\Development; podman machine start`); after a fresh start WSL forwards 5432 and 8080 to `127.0.0.1` without the SSH tunnel.
- The build lock is `E:\Development\.mydm-build.lock` (queue and log beside it). `scripts/with-build-lock.ps1` follows junctions to the checkout's real folder, and the user variable `MDM_BUILD_LOCK` names the lock for older copies of the script. The second VM lock is `E:\Development\.mydm-vm2.lock`.
- Git Bash's `pwd -W` already follows junctions, so `lab.sh` and `lab-container.sh` mount `/mnt/e/...` paths into containers. Containers made before the move still mount `/mnt/f/...`: make them again from E: (`lab.sh up <topic>`) before relying on them with F: out.
- Undo: `powershell -File E:\Tools\dev-switch\move-mydm-to-e.ps1 -Undo` (junctions out, `.f-old` folders renamed back; F:'s `.git` was never changed). F:'s `.f-old` folders are deleted only when the owner says so.
- Projects under `F:\Development` or `E:\Development` that aren't MyDM's are not part of this: leave them alone on both disks.

## Podman and PostgreSQL

PostgreSQL runs in Podman. Podman's WSL machine stops when the shell that started it exits, and its API proxy does not survive a non-interactive tool shell, so start the machine from Podman Desktop (otherwise Podman Desktop shows no containers) and run `server/deploy/dev-db.sh` once: it creates the persistent container `mdm-db` (`--restart unless-stopped`, volume `mdm-pgdata`) or starts it, calling podman inside the WSL distro directly when the API isn't reachable; WSL forwards `127.0.0.1:5432`. **Containers must show in Podman Desktop and `podman ps`** (owner, 30 Nov 2026). The machine is rootful and the scripts (`dev-db.sh`, `lab-container.sh`) run podman as root inside it, so every lab container lives in root's store. Windows `podman` and Podman Desktop only see them through the **root** connection: `podman system connection default podman-machine-default-root` (the rootless `podman-machine-default` connection shows an empty list). Both connections must use the machine's SSH port from `~/.config/containers/podman/machine/wsl/podman-machine-default.json` (`"Port"`); on 30 Nov the connections in `%APPDATA%\containers\podman-connections.json` pointed at a stale port and every `podman` call failed with "connection refused". Check with `podman system connection list` and `podman ps -a`; fix a wrong port by re-adding both connections (`podman system connection rm`/`add --identity %USERPROFILE%\.local\share\containers\podman\machine\machine`, URIs `ssh://root@127.0.0.1:<port>/run/podman/podman.sock` and `ssh://user@127.0.0.1:<port>/run/user/1000/podman/podman.sock`), keep `"IsMachine": true` on both, and set the root one as default. `podman-restart.service` is enabled in the machine, so containers with `--restart unless-stopped` (mdm-db, mydm-lab) come back after the machine restarts. Start or stop the machine with `podman machine start|stop` or Podman Desktop, never by launching the WSL distro directly. Don't create lab containers as the rootless user: they would be invisible to the scripts. `mdm-db` runs with `max_locks_per_transaction` 256 (26 Dec 2026: with the default 64, sixteen tests migrating their databases at once filled its 6,400 lock slots and every session on it, the lab servers' too, got `out of shared memory`); `dev-db.sh` passes it to a new container, and the existing one has it from `ALTER SYSTEM` (in `postgresql.auto.conf` on its volume). Undo: `ALTER SYSTEM RESET max_locks_per_transaction` and `podman restart mdm-db`, which takes about a minute, since PostgreSQL then recovers from the last checkpoint.

**Full test runs use a throwaway PostgreSQL in memory** (19 Dec 2026). `mdm-db` lies on the USB disk: while tests make and drop databases its checkpoints took up to 21 seconds, and tests then failed now and then with a `500` (`pool timed out while waiting for an open connection`; sqlx gives all test databases of a program 20 connections and waits 30 seconds). In the Podman machine: `podman run -d --rm --name mydm-<topic>-testdb --tmpfs /var/lib/postgresql/data:size=6g -e POSTGRES_USER=mdm -e POSTGRES_PASSWORD=mdm -e POSTGRES_DB=mdm -p 127.0.0.1:55432:5432 docker.io/library/postgres:17 -c fsync=off -c max_locks_per_transaction=256`, then `DATABASE_URL=postgres://mdm:mdm@127.0.0.1:55432/mdm`. The larger lock table matters when a test file starts a dozen or more databases at once: each migrates in one go, and with the default of 64 they fail with "out of shared memory" (24 Dec 2026). Run one database test alone first (`cargo test -p mdm-agent --test admin_access two_admin`): on a new server two migrations at the same moment both create the role `mdm_app`, and one fails. The machine stops when nothing holds it open, so keep a `wsl -d podman-machine-default -u root -- sleep 10800` running for the run. Build with `CARGO_PROFILE_DEV_DEBUG=0`, `CARGO_PROFILE_TEST_DEBUG=0` and `CARGO_INCREMENTAL=0`: the target folder is then about 24 GB instead of 199 GB.

**Connections into the Podman machine break** (23 Dec 2026). Now and then one connection from Windows to a `127.0.0.1` port of a container hangs for 30 seconds or is reset, while the server behind it is fine: a test can't open its first database connection, or a lab script stops with `ConnectionResetError`. `dmesg -T` in the machine then shows `page allocation failure: order:7` with `hvs_probe` in its call trace at that minute: a new channel between Windows and WSL needs 512 KB of memory in one piece, and after days of running the memory is in small pieces. `echo 1 > /proc/sys/vm/compact_memory` in the machine puts it together again for a while (it changes no setting); restarting the machine does it for longer, but stops every thread's containers. While the file cache fills the memory, compacting alone doesn't help: `sync; echo 1 > /proc/sys/vm/drop_caches` first (nothing is stopped or lost). `scripts/with-build-lock.ps1` does both before a job when fewer than 256 such pieces are free, and says after the job how often and when the memory failed (24 Dec 2026: one failure at 08:51:15 took seven tests of `boot_flow` with it, which had just started). For many database tests in a row, running them in a container in the machine (`--network host`) avoids these connections altogether. Lab scripts ask a read again instead of failing.

## Lab server

Lab server on this PC (owner, 30 Nov 2026): the mdm image in Podman, not native binaries: `sh server/deploy/lab-container.sh build` then `up` (host networking in Podman's WSL machine, ports 8080/8081/8443/8883, lab database and `.lab` secrets through an env file, content store mounted; staging runs beside the services with its feed index cache in `.lab/feed-cache` (owner, 5 Dec 2026), `MDM_STAGING=off` leaves it out, `MDM_DEMO=1` passes demo mode through); `server/deploy/lab-container-portproxy.ps1` (administrator, once) lets VMnet8 VMs in. Branch test servers keep their own ports.

**Lab servers never run as programs on the Windows host** (owner, 8 Dec 2026): only in a container or a VM. One thread's `taskkill` by program name had very likely stopped another thread's lab server. Labs use the shared server `mydm-lab` above, each with its own device group. A branch that changes the server itself gets its own container:

```sh
sh server/deploy/lab.sh build <topic>   # builds this worktree's server inside the WSL distribution (about 4 minutes the first time)
sh server/deploy/lab.sh up <topic>      # starts mydm-lab-<topic>, signs keys, prints the addresses
sh server/deploy/lab.sh down <topic>    # removes the container; the database and .lab-<topic>/ stay
sh server/deploy/lab.sh drop <topic>    # the same, and deletes the database
sh server/deploy/lab.sh restart <topic> # restarts it: periodic rounds run at once
sh server/deploy/lab.sh logs <topic>    # what it logged
sh server/deploy/lab.sh list            # every lab container and the worktree it belongs to
```

- `server/deploy/labs/<topic>.env` holds the lab's ports and options, never secrets. `EXTRA_ROLES` there (for example `code_signing`, `staging edge`) makes those intermediates too at `up`. A new lab copies one and takes an `API_PORT` no other file uses (the device API is one above it; `API_PORT` + 10000 to + 10003 are internal).
- `lab.sh` refuses to touch a container another worktree started. Stop your own lab with `down`, never by program name.
- The containers run in the Podman machine beside the shared server, with their databases in its `mdm-db`. `MYDM_WSL` and `MYDM_DB_PORT` choose another distribution, but never run two with Podman at once: both give their first container the address 10.88.0.2 on the network WSL distributions share, and `127.0.0.1:5432` can end at the wrong PostgreSQL. `lab.sh up` compares the two and refuses.
- A command with `wsl -d <distribution>` starts a stopped distribution and its containers; check `wsl -l -v` first. Never run `wsl --shutdown`: it stops every distribution.
- The `lab-*-run.sh` scripts call `lab.sh`. Single sign-on (`lab-sso-rp-test.py`) and silent sign-in (`lab-win-devsso-test.py`) start and drop their own lab (`sso`, `devsso-win`) after one `lab.sh build`.
- **When `lab.sh up` says its port does not reach the lab from this PC**, WSL may have stopped forwarding new ports (first seen 26 Dec 2026; ports it already forwarded, such as 8080 and 5432, went on working). Put the lab's ports and the whole command behind `server/deploy/lab-tunnel.py`, which forwards them over SSH for as long as the command runs: `python server/deploy/lab-tunnel.py <port,port> <command that starts the lab and tests it>`. Use the script from the repository, not a copy in another job's folder: that folder may be deleted.
- **Labs whose devices have no tunnel** (network boot, Windows 7, 8 and 8.1) run in the Linux VM `mdm-labhost` on VMware's NAT network, because VMs can't reach WSL's ports and Windows can't forward UDP (TFTP). `sh server/deploy/lab-host-vm.sh create <Ubuntu cloud image>` makes it (4 GB, Podman, `mdm-db`, fixed address 192.168.243.10), `start` and `stop` run it. Their `labs/<topic>.env` says `WHERE=vm`; `lab.sh up` copies the image `localhost/mydm/mdm:lab` (or `IMAGE`) there when it changed, the secrets to `/srv/lab/<topic>` and back; the content store stays in the VM. The API is at `http://192.168.243.10:<port>`.
- **Which labs exist and how to resume one:** `E:\Development\mydm-lab\AGENTS.md`, outside git. `lab.sh` notes each lab's worktree, commit, container and ports there in `labs/<topic>/server.txt`; the lab's thread keeps `labs/<topic>/STATUS.md`.
- **Updating the shared server** (the merge thread, after merging to `main`): dump `mdm_demo`, `sh server/deploy/lab-container.sh build` from the main checkout, then `up` with the same variables as before (`LAB=.lab-demo MDM_DEMO=1 MDM_DATABASE_URL=postgres://mdm:mdm@127.0.0.1:5432/mdm_demo`). Other threads' labs may be using it: announce it first.

## VMware lab VMs

Lab VMs live in `E:\VirtualMachines\mydm-lab`. The owner's own VMs in `D:\VirtualMachines` are not lab machines: don't touch them. **Register every new lab VM in VMware Workstation's library** (owner, 30 Nov 2026) so it shows in the UI: open its .vmx once with `vmware.exe <path to .vmx>` (adds it to `%APPDATA%\VMware\inventory.vmls`; don't edit that file while Workstation runs). The scripts that create VMs (`lab-vm.sh`, `lab-win-vm.sh`, `lab-win7-vm.sh`, `lab-pxe-vm.sh`) do this themselves; a VM made or moved by hand has to be opened once. **At most two lab VMs run at once, both from E:** (owner, 20 Dec 2026), and the Android emulator and heavy builds run alone (owner, 26 Nov 2026, after a blue screen under load; `AGENTS.md` §5 "Lab queue"); shut each down (`vmrun stop <vmx> soft`, `adb -s emulator-5554 emu kill`) before starting the next. **Keep and reuse lab VMs** (owner, 16 Dec 2026): look in the library for one that fits before making a new one, and delete one with its disk files (`vmrun stop <vmx> hard`, `vmrun deleteVM <vmx>`, then its folder) only when it is broken or the owner asks.

### Windows VMs

Windows lab VM: `server/deploy/lab-win-vm.sh <name> <ISO>` (unattended, OOBE skipped, no sleep; setup runs as a SYSTEM startup task from a config ISO and reports each step to `server/deploy/lab-log-listener.py` on the host, port 8099; `lab-win-reconfig.sh <name>` applies a changed setup without reinstalling).

Starting from the network once for a reinstall (contract §77): `lab.sh build netstart`, `lab.sh up netstart`, then `server/deploy/lab-win-network-start-test.py <ip> .lab-netstart <vmx> --restart` on a VM with `firmware = "efi"` (the VMs of `lab-win-vm.sh` have a BIOS, which the script checks too). Use `mdm-win11-efi` for it: a copy of `mdm-win11-files` turned to UEFI and GPT with `mbr2gpt`, with its own MAC (00:50:56:3a:77:01) and computer name, Secure Boot and BitLocker off, and the snapshot `uefi-clean`, to go back to after each run. Its address comes from DHCP. For the Secure Boot run, set `uefi.secureBoot.enabled = "TRUE"` in its .vmx while it is off (Windows starts that way too), and back to `"FALSE"` afterwards. Passed on 28 Dec 2026: 11/11 with `--restart`, 3/3 with Secure Boot on, 2/2 on the BIOS VM `mdm-win11`. `bcdedit` on the VM shows what the firmware holds; nothing is erased.

The steps of an app install (`lab-win-install-steps-test.py`, `mdm-win11`): the real agent installs two apps somebody asks for and a required one over a slow line; it writes what the agent answers each second and a picture of store and notification every two seconds. Its device, group and policy are taken off the shared lab server at the end; go back to a snapshot of the VM. `API`, `DEVICE` and `ADMIN_FILE` name another lab server, such as `lab.sh up steps`.

Antivirus runs use their own copy, `mdm-win11-av` (fixed address 192.168.243.61, snapshot `clean3` without any product, one snapshot per product): `server/deploy/lab-win-antivirus-test.py <ip> install|facts|work <product>` installs a product from its maker's site, records what Windows and the agent see, and runs the agent beside it against the shared lab server; trials only, never a payment card. ClamAV on Linux runs in containers: `lab-linux-antivirus-test.py build`, then without arguments.

Windows Server lab VMs: `LAB_VMS=/f/LabVMs LOCALE=en-US IMAGE="Windows Server 2025 SERVERSTANDARD" KEY= GUEST_OS=windows2022srvNext-64 sh server/deploy/lab-win-vm.sh <name> <ISO>` (2022: `windows2019srvNext-64`); they have no VMware Tools IP at first, so find the address in `C:\ProgramData\VMware\vmnetdhcp.leases` by the VM's MAC. `lab-win-vm.sh` takes `IMAGE`, `KEY` and `GUEST_OS` for Windows Server evaluation ISOs.

### Linux VMs from cloud images

Lab VMs: `server/deploy/lab-vm.sh <name> <cloud image> [ubuntu|rocky]` (VMware NAT, cloud-init user `lab` with `.lab/vm_ed25519`, VMs in `E:\VirtualMachines\mydm-lab`). `FIRMWARE=efi` boots the image with UEFI, and `SECURE_BOOT=1` also turns on Secure Boot (both cloud images boot that way; the BPF LSM spike used it). Without VMware Tools, which cloud-init installs from the internet, `vmrun getGuestIPAddress` waits forever: read the address from the VM's serial console (`serial0.fileType = "file"` in the .vmx). Rocky ignores `VM_IP` and takes a DHCP address.

### Linux lab VMs mdm-ubuntu and mdm-rocky, rebuilt by PXE

The Linux lab VMs are installed with MyDM's own network install (owner, 6 Dec 2026), from a netboot server the owner keeps for reuse. It is not a leftover: don't delete the VM `mdm-labhost` or `E:\Development\mydm-lab\netboot`. The old host server's data (database `mdm_win7_pxe` in the Podman machine, `.lab-netboot` in the worktree `E:\Development\mydm-win7`) stays until a VM has been installed from the new one.

- **Server:** the container `mydm-lab-netboot` in the VM `mdm-labhost` (see "Lab server"): `sh server/deploy/lab-host-vm.sh start`, then from `E:\Development\mydm` `sh server/deploy/lab-netboot-run.sh up`; `down` and `lab-host-vm.sh stop` when the rebuild ends. Secrets are in `E:\Development\mydm-lab\netboot` (`admin.txt`, `vault-user.json`), the content store and the loaders in the VM (`/srv/lab/netboot`), the database is `mdm_netboot_lab` there. API http://192.168.243.10:18280, device 18281/18443, TFTP UDP 69. The VMs' DHCP entries must name it: `lab-pxe-dhcp.ps1` in an elevated PowerShell, once.
- **Boot setup:** boot profiles `Lab mdm-ubuntu` (image `ubuntu-24.04.4-live-server-amd64.iso`) and `Lab mdm-rocky` (image `Rocky-9.9-x86_64-minimal.iso`), both in device group `Lab VMs`, whose policy `Lab VMs baseline` rotates the `lab` account's password. Each profile creates admin account `lab` with the `.lab/vm_ed25519.pub` key and an SSH server. Agent releases: deb and rpm 0.9.716 (from `E:\Development\mydm-win7\agent\dist`).
- **ISOs:** `E:\VirtualMachines\mydm-lab\iso` (Ubuntu 24.04.4 live server; Rocky 9.9 minimal, checked against Rocky's CHECKSUM).
- **VMs:** `E:\VirtualMachines\mydm-lab\mdm-ubuntu` and `mdm-rocky`, registered in Workstation's library. BIOS firmware, 30 GB SATA thin disk, e1000e NAT, boot order `hdd,ethernet0`, 2 GB RAM (8 GB for the Ubuntu install, 4 GB for Rocky), VNC 5911/5912. Fixed MACs `00:50:56:3a:10:01` (ubuntu) and `00:50:56:3a:10:02` (rocky) match the VMware DHCP entries from `lab-pxe-dhcp.ps1`; addresses 192.168.243.133 and 192.168.243.136 (on 15 Dec 2026 `mdm-ubuntu` got 192.168.243.130: ask `vmrun getGuestIPAddress`). Installed state: user `lab` with `.lab/vm_ed25519` and NOPASSWD sudo (`/etc/sudoers.d/90-lab`), open-vm-tools and nftables, no agent.
- **Rebuild** (one VM at a time):
  1. Delete the old `disk.vmdk` and create a new one with `vmware-vdiskmanager -c -s 30GB -a lsilogic -t 0`.
  2. Unregister the host's old boot entry (`DELETE /boot/hosts/{id}`) and register the MAC again with `POST /boot/hosts {macs, profile_id, hostname}`. A host still linked to a device boots from local disk.
  3. Boot the VM. After it enrolls, read the `lab` password with `MDM_LAB_DIR=E:\Development\mydm-lab\netboot API=http://192.168.243.10:18280/api/v1 python server/deploy/lab-vault-view.py <device> lab`.
  4. Over SSH (Git's `ssh.exe`; Windows OpenSSH rejects the key file's permissions), add `/etc/sudoers.d/90-lab`, install open-vm-tools and nftables, grow the root logical volume on Ubuntu, disable firewalld on Rocky.
  5. Remove the agent package, `/var/lib/mydm` and the mdm-firstboot unit, so lab tests start without an agent, as with the old cloud-image VMs.
- **Pitfall:** registering or replacing an agent release changes the served `install.sh` and its SHA-256. Don't do that while an install is waiting at first boot, or its pinned hash check fails in a loop.
- **Desktop screenshots on mdm-ubuntu** (6 Dec 2026): the VM is a server install. For a GNOME tray shot, take a snapshot, install `ubuntu-desktop-minimal gdm3 gnome-shell-extension-appindicator fonts-ubuntu xdotool` (without `fonts-ubuntu` the shell draws AppIndicator menus with blank labels), turn on GDM autologin for `lab` on Xorg, and add a systemd-networkd file for `ens160` before rebooting: the desktop's netplan default asks for NetworkManager, which `--no-install-recommends` leaves out, and the network stays down. A demo policy's firewall then drops SSH, so drive the desktop over VNC (`server/deploy/lab-vnc-shot.py` has `{super}` and `{ctrlaltf3}`) and click the tray with `xdotool` from a terminal there. Revert and delete the snapshot afterwards.
- **Windows Update with one DNS name** (mdm-win11): `sh server/deploy/lab.sh build wsusname`, then `CARGO_TARGET_DIR=<target> python server/deploy/lab-win-wsusname-test.py` with the agent built. It puts the lab server behind Nginx Proxy Manager, claims, starts, reverts and stops the VM by itself, and takes 75 to 90 minutes, since it also takes KB5127690 off the VM and lets Windows Update install it again from MyDM.
- **Held scripts, local accounts and compliance enforce mode** (mdm-win11, mdm-ubuntu; not run yet): `sh server/deploy/lab.sh build gaps`, then `CARGO_TARGET_DIR=<target> python server/deploy/lab-gaps-test.py --platform windows` with the agent built (`cargo build -p mdm-agent`), and `python server/deploy/lab-gaps-test.py --platform linux` with a static Linux agent in `agent/dist` or named with `--agent`. One after the other: both use the same lab server, which each run removes with its database. A run claims, starts, reverts and stops its VM by itself and takes about 75 minutes, since a script run can't expire sooner than after an hour.
- **Enrollment with one DNS name** (Ubuntu container, mdm-win11, emulator): `sh server/deploy/lab.sh build onename`, then `python server/deploy/lab-onename-enroll-test.py <folder> [linux] [windows] [android]`, where the folder holds the `.deb`, the `.msi`, the `.apk` and `SHA256SUMS` of a published release. It tries new install commands and links and those of the release before, and gives the VM back by itself.
- **Windows tray screenshots** (mdm-win11): `python server/deploy/lab-win-tray-shot.py <vm ip> <group id>` runs a copy of the branch's agent and tray against the lab server through an SSH tunnel and saves `windows-11-tray-menu.png`. The lab user must be signed in on the screen; take a snapshot first and revert it afterwards.
- **Step-by-step pictures of the tray and App Store** (GIFs in the guides): Windows with `server/deploy/lab-win-tour.py` on mdm-win11 (snapshot first, revert afterwards), Linux with `server/deploy/lab-linux-tour.py <pc> up <group id>`, `tour`, `down` (pc: `ubuntu-gnome`, `ubuntu-kde`, `ubuntu-cinnamon`, `rocky-gnome`). The Linux PCs are containers with a virtual screen and the real packages from `agent/dist`, enrolled in the lab server. Send each one **Unenroll** from the console before `down`, since the server retires a device only when its unenroll completes; remove the images (`localhost/mydm/linux-desktop-*`) afterwards. `python scripts/make-gif.py <tour folder> docs/images/<name>.gif` turns a tour into a GIF. The pictures of 28 Dec 2026 come from plain containers instead, for GNOME, KDE Plasma and Xfce made from the images of `agent/packaging/tray-desktop.sh`, with a release's packages unpacked in them and `tray-fake-agent.py` as the agent: `FAKE_STORE=1`, and `MDM_APP_ICONS` naming a folder with each app's own icon as `<id>.png`.

### Windows 7 and 8.1 VMs

Network installs with the administrator of the group's policies (`managed_admin`, docs/NETBOOT.md "The administrator from the policies"), not run yet: Debian on BIOS and UEFI in KVM with `server/deploy/lab-debian-netboot-test.py`, which checks it on both. Ubuntu and Windows on the netboot server above, once its image is built from a main that has the option: `python server/deploy/lab-netboot-setup.py --managed-admin labco-admin …` with the ISOs and agent packages, install the VM, then the same command with `--check <host name>`.

Network installs and lab runs of the Windows 7, 8 and 8.1 agent (`docs/design/windows-7-8-and-8-1-agent.md`, "Lab findings") use the same netboot server, from the worktree `E:\Development\mydm-win7`:

1. Build with `CARGO_TARGET_DIR=E:\BuildCache\mydm-win7-target` (build output goes under `E:\BuildCache`, never on C:, which is small, or F:, a USB disk), `-j2`, below-normal priority. The Windows 7 agent and tray: `MDM_WIN7_TARGET_DIR=E:\BuildCache\mydm-win7-nightly-target MDM_AGENT_VERSION=0.9.<n> powershell -File agent\packaging\build-win7.ps1 -Arch x86_64 -Jobs 2`, then the MSI: `VARIANT=win7 MDM_AGENT_VERSION=0.9.<n> SIGN_P12=/src/.lab/codesign.p12 SIGN_PASS_FILE=/src/.lab/codesign.pass sh agent/packaging/build.sh msi agent/dist/win7-x86_64/mdm-agent.exe x86_64`. Every lab MSI needs a higher version (last used: 0.9.716).
2. Lab server: the netboot server above (DB `mdm_netboot_lab` in `mdm-labhost`, API `http://192.168.243.10:18280`, admin token `E:\Development\mydm-lab\netboot\admin.txt`). Register an MSI with `POST /api/v1/agent-releases/desktop?variant=win7`; on a VM it downloads from `http://192.168.243.10:18281/mdm/agent/<sha256>`.
3. VMs (at most two at a time, `vmrun -T ws start <vmx> nogui`): `E:\VirtualMachines\mydm-lab\mdm-pxe-win7` (VNC 5918) and `mdm-pxe-win81` (VNC 5919). Sign in with the MyDM tile as `alice.tan` / `Store-Lab-2026!` (Switch User, then the "Sign in with your work account" tile). Drive them with `server/deploy/lab-vnc-shot.py 127.0.0.1 <port> out.png --keys '...'`: VMware's VNC server ignores click positions, so use the keyboard (`{tab}`, `{shifttab}`, `{alttab}`, `{winr}`, `{winb}`, `{backspace}`, arrows); type paths with forward slashes or `Join-Path` (the typer loses some backslash sequences). The Windows 7 VM has VMware Tools 11.3.5 (deployed through the MyDM policy "VMware Tools (lab)"), 3D on in its .vmx and a `winsat formal` run, which is what turns Aero on.
4. A whole network install again: `python server/deploy/lab-win7-pxe-test.py --target 7|8.1 setup`, power the VM on, then `... watch` (7/7 expected).
5. Store seed for screenshots: `MYDM_WSL=podman-machine-default LAB=.lab-netboot DB=mdm_win7_pxe API=http://127.0.0.1:18280/api/v1 python server/deploy/lab-store-seed.py`.
6. A Windows 7 VM without network install: `server/deploy/lab-win7-vm.sh` (Windows 7 has no OpenSSH and no supported VMware Tools: the VM runs `lab-win7-setup.ps1`, then polls the host lab shell `lab-win7-shell.py`), `lab-win7-run.sh` and `lab-win7-test.py`; pick the edition with `INDEX` (index 1 of the multi-edition DVD is Home Basic, without BitLocker). `WIN=8.1` makes a Windows 8.1 Pro VM the same way from Microsoft's x64 DVD (prerequisites KB2919442, KB2919355 and WMF 5.1 KB3191564; not run yet).
7. VMware Workstation is in `C:\Program Files\VMware\VMware Workstation` since its last update. The lab scripts look there; with an older Workstation in `Program Files (x86)`, set `VMRUN`, `WS`, `VDM` or `VMW` where the script reads them.

When the Windows 7 and 8.1 follow-ups in `TODO.md` are done, delete the VMs `mdm-pxe-win7`, `mdm-pxe-win81`, `win7-prereq` and `win81-prereq` and their target dirs `E:\BuildCache\mydm-win7-*` and `E:\Development\mydm-cache\win7-nightly-target` (keep the netboot server above).

`mdm-win7` (Windows 7 SP1, VMware Tools and the Aero theme, so windows have real glass) and `mdm-win81` (Windows 8.1 Pro), installed on 25 Dec 2026 without an agent (`mdm-win7` got what the agent needs on 27 Dec 2026: KB4490628, KB4474419, .NET Framework 4.8 and WMF 5.1), are kept in `E:\VirtualMachines\mydm-lab` for looking at the older MyDM window and App Store. Their screens are on VNC ports 5921 and 5922 of 127.0.0.1 (`server/deploy/lab-vnc-shot.py`). Shut them down from inside (`shutdown /s /t 0`): a soft stop from VMware hangs. They have no SSH: commands go through `lab-win7-shell.py`, which `mdm-win7` asks on port 8098 and `mdm-win81` on port 8096 of 192.168.243.1. Windows PowerShell is 5.1 on `mdm-win7` and 4.0 on `mdm-win81`. `Shell_NotifyIconGetRect` doesn't find a tray icon behind the taskbar's arrow there; ask with `NIM_MODIFY` instead, as `lab-win-tray-watch-test.py` does.

## Android emulator

The Android SDK is at `%LOCALAPPDATA%\Android\Sdk`. Lab run against the shared server on 8080: `sh android/scripts/fresh-emulator-e2e.sh`. Feature tests are the `android/scripts/*-emulator-test.sh` scripts on the API 35 emulator. **Always pass the emulator serial to adb**: a real phone is sometimes attached. Shut the emulator down after a run (`adb -s emulator-5554 emu kill`). C: has no room for more system images: newer ones (Android 16 and 17, Google APIs x86_64) are unpacked in `E:\Development\mydm-lab\android-images\android-<level>\x86_64` from the zips on `dl.google.com` (SHA-1 checked against `sys-img2-4.xml`), and scripts that take `--image` (`android/scripts/dpm-spike-emulator-test.py`) make an AVD that points there.

## Container and load tests

`deploy/container-test.sh` deploys the image + PostgreSQL on a podman network, bootstraps signing and PKI (offline keys in `.lab/container`), and tests Debian and Rocky agent containers (one-liner, certificate login, policy, MQTT push, unenroll); `down` removes it.

Phase 1 exit test: `python server/deploy/lab-phase1-exit-test.py <static mydm-agent x86_64>` with `IMAGE` set to an image built from the commit under test (`agent/packaging/build.sh linux` with `ARCHES=x86_64` for the agent). On the podman network `mdmex` it starts PostgreSQL 17, the image (console on 127.0.0.1:18190 only) and an Ubuntu 24.04 client, runs `lab-setup.sh` into `.lab-exittest` (a fresh set every run), then checks enrollment over pinned TLS, a signed policy, a command over MQTT, a command by polling with port 8883 dropped by the client's firewall, renewal of an expired certificate through the recovery path, a Read-only token refused on publish, and a backup restored into a scratch database; it removes everything at the end (`--keep` leaves it, `--down` removes it). 14 Dec 2026: 19/19.

Upgrade and rollback drill: `python server/deploy/lab-upgrade-drill.py --previous <image> --new <image> --agent-previous <file> --agent-older <file>` ([what it checks](design/backup-upgrade-and-rollback.md#upgrade-and-rollback-drill)). Images are tags in Podman's store or `podman save` archives; the agents are the static `mydm-agent-<version>-linux-x86_64` files of the last two releases. It downloads nothing: `--check` lists what is missing. Build the new image from the tree the script is in, since it compares the database with that tree's migrations. Containers, volumes and the network are named `mydm-updrill…`, and one loopback port inside the Podman machine is used (`DRILL_PORT`, 25170). It needs about 3 GB of memory and is a heavy job, so run it through `scripts/with-build-lock.ps1`. `--keep` leaves everything for a look, `--down` removes it. Not run yet (27 Dec 2026).

MQTT broker load: `sh server/deploy/lab-mqtt-load.sh [devices] [groups]` (heavy job; release build in a rust container, own database `mdm_mqtt_lab`, ports 18960/18963; `clean` removes it) connects that many simulated devices with their own client certificates and prints connect rate, broker memory and CPU, and push latency; the phase 0 run held 20,000 (`docs/design/messaging-and-push-mqtt.md` "Load spike"). Run it again after changing `mdm-broker`.

Device API load: `sh server/deploy/lab-device-load.sh [devices] [groups]` (default 20,000 devices in 20 groups; heavy job, start it through `scripts/with-build-lock.ps1`) builds the services and the load tool, starts a PostgreSQL and a server of its own in containers with limited CPU and memory, enrolls the devices and plays an ordinary day, a policy change and a mass reconnect ([what it does and its limits](design/scalability-device-side-decisions-queues-and-server-pools.md#build-spec-load-test-with-simulated-devices)).

- **Size of the tested server:** `SERVER_CPUS=2 SERVER_MEMORY=2g DB_CPUS=1.5 DB_MEMORY=2g`. The load tool runs in a third container without limits; the Podman machine has 6 processors, so leave it at least two.
- **How busy:** `SPEED=2.5` (the default) shortens the 15 minutes between rounds, so 20,000 devices ask as often as 50,000. The steady phase then takes 12 minutes. More options of the tool go into `LOAD_ARGS`, for example `LOAD_ARGS="--phases reconnect"`. Start with a small run: `sh server/deploy/lab-device-load.sh 500 5`.
- **Results:** per route the number of requests, 50th, 95th and 99th percentile, busy answers and errors, on screen and in `.lab-device-load/result-<devices>-<time>.txt` and `.json`. Exit code 0: limits met; 1: missed; 2: not set up right; 3: the load tool's machine was the bottleneck, so the run says nothing about the server.
- **Again:** the devices stay enrolled (`.lab-device-load/devices.json`), so the next run uses them. The containers are removed at the end (`KEEP=1` leaves the server running). `clean` removes containers, database, build output and secrets.
- **Ports** on 127.0.0.1: 18950 (API), 18951 and 18953 (device API), 18954 (PostgreSQL). `mdm-db` is not used.

Never point the tool at a server in use: it fills it with made-up devices and floods it.

SAML against Keycloak: `sh server/deploy/lab-saml-keycloak.sh` (needs `DATABASE_URL` for the dev database) starts Keycloak 26.4 in the root Podman store on 127.0.0.1:18480 (admin password generated into `.lab/saml-keycloak-admin`, handed over through the environment), runs the ignored test `mdm-device/tests/saml_keycloak.rs` (realm, person, SAML client requiring signed requests, sign-in through the login form, replay, ForceAuthn step-up), then removes the container, the image and the password (`KEEP_IMAGE=1` keeps the image; `up`, `test`, `down` run one step). 6 Dec 2026: passes.

## Pictures for the guides

Rules for pictures are in `AGENTS.md` §5 ("Before a screenshot is taken or replaced"). This is how to make them.

**A server with sample data.** The lab `docs` is a demo server on its own ports and database, running a released image, so nothing is built on the server side; only the console comes from your checkout:

```sh
(cd console && npm ci && npx vite build)            # the console the pictures show
export LAB=E:/BuildCache/mydm-docs-lab IMAGE=docker.io/yplo/mydm:<version> KEYS=none
sh server/deploy/lab.sh up docs                     # server/deploy/labs/docs.env: ports 24940, 24941, 24943
export API=http://127.0.0.1:24940/api/v1 DEVICE_API=http://127.0.0.1:24941/device/v1 DB=mdm_docs_lab
python server/deploy/lab-docs-seed.py               # twelve made-up devices; then the other lab-docs-*-seed.py
```

Demo mode reads the public feeds first, which takes about a quarter of an hour, then downloads its sample apps. `DEMO= sh server/deploy/lab.sh up docs` starts the same database as an ordinary server, for pages that would show the demo warning. `sh server/deploy/lab.sh drop docs` removes it all.

**Real app icons.** MyDM draws a stand-in for an app without an icon: a gear, `</>`, four squares, a single letter. It must not be in a picture. One command puts real apps on a lab server (7-Zip, Notepad++, VLC, Firefox, CMake, Flameshot and AntennaPod), offers them to the group "Real apps (lab)" and ends well only when each shows its own icon:

```sh
sh server/deploy/lab.sh apps <topic>                      # or, for any server:
python server/deploy/lab_real_apps.py --api http://127.0.0.1:8080/api/v1 --token-file .lab/admin.txt
```

- **Downloads** (230 MB) are made once, checked against the SHA-256 in `server/deploy/lab-real-apps.json` and kept in `E:\BuildCache\mydm-app-cache`, elsewhere in `mydm-app-cache` of your cache folder (`--cache` or `MDM_APP_CACHE` for another). No package is ever run on this PC.
- **Offline:** `--download` fills the cache beforehand; `--offline` then downloads nothing and names what is missing.
- **Another app:** add an entry to that file: a fixed version's address on the maker's site (never "latest"), its size, and the SHA-256 the maker publishes, with where you found it in `checksum_from`. An `.exe` also needs `setting` (see Firefox). Check with `python server/deploy/lab_real_apps_test.py`.
- `lab-store-seed.py` and `lab-docs-icons-seed.py` take their real apps from the same list. For them `OFFLINE=1` means only from the cache, and `NO_DOWNLOADS=1` leaves the real apps out (the store seed then offers made-up ones), for tests without internet.

For any other app, by hand:

1. Load the real package: track the app from its feed and approve a version, or upload it (`mydmctl apps upload-desktop`, `upload-android`).
2. Wait until the server has read it: the app's `icon_sha256` in `GET /api/v1/apps` is no longer empty. An uploaded Windows or Linux package isn't in that list: ask `GET /api/v1/package-jobs/<its SHA-256>` until `done`. Packages over 256 MB wait up to a day for a quiet server; `mydmctl apps read-now` reads one sooner.
3. Publish the policy that offers the app only then: the icon goes into the setting when it is published.
4. Check it: the `ETag` of `GET /api/v1/apps/<id>/icon` starts with the picture's SHA-256. An `ETag` such as `material-media` is a stand-in.
5. Use a browser or a device without a cache of the older icon: the server lets them keep an icon, also a stand-in, for a day.

Installed apps show the icon a device sent (contract §62); `lab-docs-icons-seed.py` sends the catalog's own icons, and those of the real apps above, for the made-up devices. A made-up company app needs a small real program with an icon of its own.

**Console.** `console/scripts/docs-shots.json` lists every console picture with its address, size and clicks:

```sh
BROWSER="C:/Program Files (x86)/Microsoft/Edge/Application/msedge.exe" CONSOLE_URL=http://127.0.0.1:24940 \
ADMIN=$(cat $LAB/admin.txt) OUT=E:/BuildCache/mydm-docs-shots node console/scripts/docs-shots.mjs console-device
```

It takes the pictures whose names start with the words given, or all of them, and refuses one that still loads, shows an error, misses a button it should press or shows a stand-in icon; a refused picture is saved as `refused-…` with the reason on the screen. Look at the others at full size and copy the good ones to `docs/images`. GIFs: `console/scripts/tour.mjs` and `scripts/make-gif.py`; the first-run wizard: `console/scripts/wizard-screenshots.mjs`.

**Windows, Linux and Android.** The lab scripts take these on the lab machines, in turn with everybody else (`AGENTS.md` §5 "Lab queue"): `server/deploy/lab-win-store-test.py --shots` and `lab-win-tour.py` (Windows 11), `lab-win7-test.py` (Windows 7 and 8.1), `lab-linux-store-test.py` (Linux desktops), `android/scripts/screenshots.sh` and `store-emulator-test.sh` (Android).

## Yocto Project images

Yocto Project (`yocto/README.md`): `sh server/deploy/lab-yocto-test.sh build` builds the static agent and `mydm-image-minimal` with kas in podman (build directory in the podman volume `mydm-yocto`, downloads and shared state in `E:\Development\mydm-yocto-cache`, 4 threads at nice 10; the first build pulls the public shared state from sstate.yoctoproject.org), `test` boots it in QEMU against the lab server (guest sees the host as 10.0.2.2:8443, SSH on host port 2222), `clean` removes volume and caches. The build is a heavy job (one at a time). Agent code that must behave differently in an image checks `crate::image::built_in` (the recipe's marker), never the distribution name.
