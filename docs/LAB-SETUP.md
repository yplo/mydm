# Lab setup

How the test lab on the development PC is set up: the Podman machine with PostgreSQL and the lab server, the VMware lab VMs, the Android emulator and the container, load and Yocto tests. The rules for using it (one heavy job at a time, build limits, the lab queue, cleaning up after a run) are in [`AGENTS.md`](../AGENTS.md) §5 and rule 3; lab machine addresses and gotchas that change often are in [`MEMORY.md`](../MEMORY.md). Each feature's own lab script and its last result are named in `AGENTS.md` §8 and the user guides.

<!-- toc:begin -->
**Contents**

- [Podman and PostgreSQL](#podman-and-postgresql)
- [Lab server](#lab-server)
- [VMware lab VMs](#vmware-lab-vms)
  - [Windows VMs](#windows-vms)
  - [Linux VMs from cloud images](#linux-vms-from-cloud-images)
  - [Linux lab VMs mdm-ubuntu and mdm-rocky, rebuilt by PXE](#linux-lab-vms-mdm-ubuntu-and-mdm-rocky-rebuilt-by-pxe)
  - [Windows 7 and 8.1 VMs](#windows-7-and-81-vms)
- [Android emulator](#android-emulator)
- [Container and load tests](#container-and-load-tests)
- [Yocto Project images](#yocto-project-images)
<!-- toc:end -->

## Podman and PostgreSQL

PostgreSQL runs in Podman. Podman's WSL machine stops when the shell that started it exits, and its API proxy does not survive a non-interactive tool shell, so start the machine from Podman Desktop (otherwise Podman Desktop shows no containers) and run `server/deploy/dev-db.sh` once: it creates the persistent container `mdm-db` (`--restart unless-stopped`, volume `mdm-pgdata`) or starts it, calling podman inside the WSL distro directly when the API isn't reachable; WSL forwards `127.0.0.1:5432`. **Containers must show in Podman Desktop and `podman ps`** (owner, 30 Nov 2026). The machine is rootful and the scripts (`dev-db.sh`, `lab-container.sh`) run podman as root inside it, so every lab container lives in root's store. Windows `podman` and Podman Desktop only see them through the **root** connection: `podman system connection default podman-machine-default-root` (the rootless `podman-machine-default` connection shows an empty list). Both connections must use the machine's SSH port from `~/.config/containers/podman/machine/wsl/podman-machine-default.json` (`"Port"`); on 30 Nov the connections in `%APPDATA%\containers\podman-connections.json` pointed at a stale port and every `podman` call failed with "connection refused". Check with `podman system connection list` and `podman ps -a`; fix a wrong port by re-adding both connections (`podman system connection rm`/`add --identity %USERPROFILE%\.local\share\containers\podman\machine\machine`, URIs `ssh://root@127.0.0.1:<port>/run/podman/podman.sock` and `ssh://user@127.0.0.1:<port>/run/user/1000/podman/podman.sock`), keep `"IsMachine": true` on both, and set the root one as default. `podman-restart.service` is enabled in the machine, so containers with `--restart unless-stopped` (mdm-db, mydm-lab) come back after the machine restarts. Start or stop the machine with `podman machine start|stop` or Podman Desktop, never by launching the WSL distro directly. Don't create lab containers as the rootless user: they would be invisible to the scripts.

## Lab server

Lab server on this PC (owner, 30 Nov 2026): the mdm image in Podman, not native binaries: `sh server/deploy/lab-container.sh build` then `up` (host networking in Podman's WSL machine, ports 8080/8081/8443/8883, lab database and `.lab` secrets through an env file, content store mounted; staging runs beside the services with its feed index cache in `.lab/feed-cache` (owner, 5 Dec 2026), `MDM_STAGING=off` leaves it out, `MDM_DEMO=1` passes demo mode through); `server/deploy/lab-container-portproxy.ps1` (administrator, once) lets VMnet8 VMs in. Branch test servers keep their own ports.

Branch test servers run the services as native binaries on their own ports and database, each started by the branch's `server/deploy/lab-*-run.sh` script. Windows Firewall blocks inbound connections to `mdm-device` and `mdm-broker` unless their rules allow `LocalSubnet`; without that only the emulator (10.0.2.2, loopback) reaches the lab server, not WSL containers or VMware VMs.

## VMware lab VMs

Lab VMs live in `C:\VirtualMachines\mydm-lab`. The owner's own VMs in `D:\VirtualMachines` are not lab machines: don't touch them. **Register every new lab VM in VMware Workstation's library** (owner, 30 Nov 2026) so it shows in the UI: open its .vmx once with `vmware.exe <path to .vmx>` (adds it to `%APPDATA%\VMware\inventory.vmls`; don't edit that file while Workstation runs). **Run the lab one at a time** (owner, 26 Nov 2026, after a blue screen under load): at most one lab VM, the Android emulator or one heavy container build running at once besides PostgreSQL; shut each down (`vmrun stop <vmx> soft`, `adb -s emulator-5554 emu kill`) before starting the next. Once a VM is no longer needed, delete it with its disk files (`vmrun stop <vmx> hard`, `vmrun deleteVM <vmx>`, then its folder).

### Windows VMs

Windows lab VM: `server/deploy/lab-win-vm.sh <name> <ISO>` (unattended, OOBE skipped, no sleep; setup runs as a SYSTEM startup task from a config ISO and reports each step to `server/deploy/lab-log-listener.py` on the host, port 8099; `lab-win-reconfig.sh <name>` applies a changed setup without reinstalling).

Windows Server lab VMs: `LAB_VMS=/d/LabVMs LOCALE=en-US IMAGE="Windows Server 2025 SERVERSTANDARD" KEY= GUEST_OS=windows2022srvNext-64 sh server/deploy/lab-win-vm.sh <name> <ISO>` (2022: `windows2019srvNext-64`); they have no VMware Tools IP at first, so find the address in `C:\ProgramData\VMware\vmnetdhcp.leases` by the VM's MAC. `lab-win-vm.sh` takes `IMAGE`, `KEY` and `GUEST_OS` for Windows Server evaluation ISOs.

### Linux VMs from cloud images

Lab VMs: `server/deploy/lab-vm.sh <name> <cloud image> [ubuntu|rocky]` (VMware NAT, cloud-init user `lab` with `.lab/vm_ed25519`, VMs in `C:\VirtualMachines\mydm-lab`).

### Linux lab VMs mdm-ubuntu and mdm-rocky, rebuilt by PXE

The Linux lab VMs are installed with MyDM's own network install (owner, 6 Dec 2026), from a netboot server the owner keeps for reuse. It is not a leftover: don't delete it, its database or the `D:\Development\mydm-win7` worktree it runs from.

- **Server:** binaries in `C:\Users\yplo\.cache\mydm-netboot-target\debug` (Windows Firewall already allows this path). Secrets and the content store are in `D:\Development\mydm-win7\.lab-netboot` (`admin.txt`, `vault-user.json`). Database `mdm_win7_pxe` in the `mdm-db` container. Ports: API 127.0.0.1:18280, device 18281/18443, TFTP UDP 69. Loaders are in `D:\Development\mydm\.lab\netboot`. Start it from `D:\Development\mydm-win7` with `LAB=.lab-netboot MDM_DATABASE_URL=postgres://mdm:mdm@127.0.0.1:5432/mdm_win7_pxe sh server/deploy/lab-netboot-run.sh`, and stop it when the rebuild ends.
- **Boot setup:** boot profiles `Lab mdm-ubuntu` (image `ubuntu-24.04.4-live-server-amd64.iso`) and `Lab mdm-rocky` (image `Rocky-9.9-x86_64-minimal.iso`), both in device group `Lab VMs`, whose policy `Lab VMs baseline` rotates the `lab` account's password. Each profile creates admin account `lab` with the `.lab/vm_ed25519.pub` key and an SSH server. Agent releases: deb and rpm 0.9.716 (from `D:\Development\mydm-win7\agent\dist`).
- **ISOs:** `C:\VirtualMachines\mydm-lab\iso` (Ubuntu 24.04.4 live server; Rocky 9.9 minimal, checked against Rocky's CHECKSUM).
- **VMs:** `C:\VirtualMachines\mydm-lab\mdm-ubuntu` and `mdm-rocky`, registered in Workstation's library. BIOS firmware, 30 GB SATA thin disk, e1000e NAT, boot order `hdd,ethernet0`, 2 GB RAM (8 GB for the Ubuntu install, 4 GB for Rocky), VNC 5911/5912. Fixed MACs `00:50:56:3a:10:01` (ubuntu) and `00:50:56:3a:10:02` (rocky) match the VMware DHCP entries from `lab-pxe-dhcp.ps1`; addresses 192.168.243.133 and 192.168.243.136. Installed state: user `lab` with `.lab/vm_ed25519` and NOPASSWD sudo (`/etc/sudoers.d/90-lab`), open-vm-tools and nftables, no agent.
- **Rebuild** (one VM at a time):
  1. Delete the old `disk.vmdk` and create a new one with `vmware-vdiskmanager -c -s 30GB -a lsilogic -t 0`.
  2. Unregister the host's old boot entry (`DELETE /boot/hosts/{id}`) and register the MAC again with `POST /boot/hosts {macs, profile_id, hostname}`. A host still linked to a device boots from local disk.
  3. Boot the VM. After it enrolls, read the `lab` password with `MDM_LAB_DIR=D:\Development\mydm-win7\.lab-netboot API=http://127.0.0.1:18280/api/v1 python server/deploy/lab-vault-view.py <device> lab`.
  4. Over SSH (Git's `ssh.exe`; Windows OpenSSH rejects the key file's permissions), add `/etc/sudoers.d/90-lab`, install open-vm-tools and nftables, grow the root logical volume on Ubuntu, disable firewalld on Rocky.
  5. Remove the agent package, `/var/lib/mydm` and the mdm-firstboot unit, so lab tests start without an agent, as with the old cloud-image VMs.
- **Pitfall:** registering or replacing an agent release changes the served `install.sh` and its SHA-256. Don't do that while an install is waiting at first boot, or its pinned hash check fails in a loop.

### Windows 7 and 8.1 VMs

Network installs and lab runs of the Windows 7, 8 and 8.1 agent (`docs/design/windows-7-8-and-8-1-agent.md`, "Lab findings") use the same netboot server, from the worktree `D:\Development\mydm-win7`:

1. Build with `CARGO_TARGET_DIR=D:\Development\mydm-cache\win7-target`, `-j2`, below-normal priority. The Windows 7 agent and tray: `MDM_WIN7_TARGET_DIR=D:\Development\mydm-cache\win7-nightly-target MDM_AGENT_VERSION=0.9.<n> powershell -File agent\packaging\build-win7.ps1 -Arch x86_64 -Jobs 2`, then the MSI: `VARIANT=win7 MDM_AGENT_VERSION=0.9.<n> SIGN_P12=/src/.lab/codesign.p12 SIGN_PASS_FILE=/src/.lab/codesign.pass sh agent/packaging/build.sh msi agent/dist/win7-x86_64/mdm-agent.exe x86_64`. Every lab MSI needs a higher version (last used: 0.9.716).
2. Lab server: `sh .lab-win7/pxe-run.sh` in the worktree (DB `mdm_win7_pxe`, API `http://127.0.0.1:18280`, device API 18281, TFTP 69, admin token `.lab-netboot/admin.txt`). Register an MSI with `POST /api/v1/agent-releases/desktop?variant=win7`; on a VM it downloads from `http://192.168.243.1:18281/mdm/agent/<sha256>`.
3. VMs (one at a time, `vmrun -T ws start <vmx> nogui`): `C:\VirtualMachines\mydm-lab\mdm-pxe-win7` (VNC 5918) and `mdm-pxe-win81` (VNC 5919). Sign in with the MyDM tile as `alice.tan` / `Store-Lab-2026!` (Switch User, then the "Sign in with your work account" tile). Drive them with `server/deploy/lab-vnc-shot.py 127.0.0.1 <port> out.png --keys '...'`: VMware's VNC server ignores click positions, so use the keyboard (`{tab}`, `{shifttab}`, `{alttab}`, `{winr}`, `{winb}`, `{backspace}`, arrows); type paths with forward slashes or `Join-Path` (the typer loses some backslash sequences). The Windows 7 VM has VMware Tools 11.3.5 (deployed through the MyDM policy "VMware Tools (lab)"), 3D on in its .vmx and a `winsat formal` run, which is what turns Aero on.
4. A whole network install again: `python server/deploy/lab-win7-pxe-test.py --target 7|8.1 setup`, power the VM on, then `... watch` (7/7 expected).
5. Store seed for screenshots: `LAB=.lab-netboot DB=mdm_win7_pxe API=http://127.0.0.1:18280/api/v1 python server/deploy/lab-store-seed.py`.
6. A Windows 7 VM without network install: `server/deploy/lab-win7-vm.sh` (Windows 7 has no OpenSSH and no supported VMware Tools: the VM runs `lab-win7-setup.ps1`, then polls the host lab shell `lab-win7-shell.py`), `lab-win7-run.sh` and `lab-win7-test.py`; pick the edition with `INDEX` (index 1 of the multi-edition DVD is Home Basic, without BitLocker).

When the Windows 7 and 8.1 follow-ups in `TODO.md` are done, delete the VMs `mdm-pxe-win7`, `mdm-pxe-win81`, `win7-prereq` and `win81-prereq` and `D:\Development\mydm-cache\win7-*` (keep the netboot server above).

## Android emulator

The Android SDK is at `%LOCALAPPDATA%\Android\Sdk`. Lab run against native services: `sh server/deploy/lab-run.sh` (both services, secrets in `.lab/`), once `server/deploy/lab-setup.sh`, then `sh android/scripts/fresh-emulator-e2e.sh`. Feature tests are the `android/scripts/*-emulator-test.sh` scripts on the API 35 emulator. **Always pass the emulator serial to adb**: a real phone is sometimes attached. Shut the emulator down after a run (`adb -s emulator-5554 emu kill`).

## Container and load tests

`deploy/container-test.sh` deploys the image + PostgreSQL on a podman network, bootstraps signing and PKI (offline keys in `.lab/container`), and tests Debian and Rocky agent containers (one-liner, certificate login, policy, MQTT push, unenroll); `down` removes it.

MQTT broker load: `sh server/deploy/lab-mqtt-load.sh [devices] [groups]` (heavy job; release build in a rust container, own database `mdm_mqtt_lab`, ports 18960/18963; `clean` removes it) connects that many simulated devices with their own client certificates and prints connect rate, broker memory and CPU, and push latency; the phase 0 run held 20,000 (`docs/design/messaging-and-push-mqtt.md` "Load spike"). Run it again after changing `mdm-broker`.

## Yocto Project images

Yocto Project (`yocto/README.md`): `sh server/deploy/lab-yocto-test.sh build` builds the static agent and `mydm-image-minimal` with kas in podman (build directory in the podman volume `mydm-yocto`, downloads and shared state in `D:\Development\mydm-yocto-cache`, 4 threads at nice 10; the first build pulls the public shared state from sstate.yoctoproject.org), `test` boots it in QEMU against the lab server (guest sees the host as 10.0.2.2:8443, SSH on host port 2222), `clean` removes volume and caches. The build is a heavy job (one at a time). Agent code that must behave differently in an image checks `crate::image::built_in` (the recipe's marker), never the distribution name.
