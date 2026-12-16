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
- **Labs whose devices have no tunnel** (network boot, Windows 7, 8 and 8.1) run in the Linux VM `mdm-labhost` on VMware's NAT network, because VMs can't reach WSL's ports and Windows can't forward UDP (TFTP). `sh server/deploy/lab-host-vm.sh create <Ubuntu cloud image>` makes it (4 GB, Podman, `mdm-db`, fixed address 192.168.243.10), `start` and `stop` run it. Their `labs/<topic>.env` says `WHERE=vm`; `lab.sh up` copies the image `localhost/mydm/mdm:lab` (or `IMAGE`) there when it changed, the secrets to `/srv/lab/<topic>` and back; the content store stays in the VM. The API is at `http://192.168.243.10:<port>`.
- **Which labs exist and how to resume one:** `F:\Development\mydm-lab\AGENTS.md`, outside git. `lab.sh` notes each lab's worktree, commit, container and ports there in `labs/<topic>/server.txt`; the lab's thread keeps `labs/<topic>/STATUS.md`.
- **Updating the shared server** (the merge thread, after merging to `main`): dump `mdm_demo`, `sh server/deploy/lab-container.sh build` from the main checkout, then `up` with the same variables as before (`LAB=.lab-demo MDM_DEMO=1 MDM_DATABASE_URL=postgres://mdm:mdm@127.0.0.1:5432/mdm_demo`). Other threads' labs may be using it: announce it first.

## VMware lab VMs

Lab VMs live in `F:\VirtualMachines\mydm-lab`. The owner's own VMs in `F:\VirtualMachines` are not lab machines: don't touch them. **Register every new lab VM in VMware Workstation's library** (owner, 30 Nov 2026) so it shows in the UI: open its .vmx once with `vmware.exe <path to .vmx>` (adds it to `%APPDATA%\VMware\inventory.vmls`; don't edit that file while Workstation runs). The scripts that create VMs (`lab-vm.sh`, `lab-win-vm.sh`, `lab-win7-vm.sh`, `lab-pxe-vm.sh`) do this themselves; a VM made or moved by hand has to be opened once. **Run the lab one at a time** (owner, 26 Nov 2026, after a blue screen under load): at most one lab VM, the Android emulator or one heavy container build running at once besides PostgreSQL; shut each down (`vmrun stop <vmx> soft`, `adb -s emulator-5554 emu kill`) before starting the next. **Keep and reuse lab VMs** (owner, 16 Dec 2026): look in the library for one that fits before making a new one, and delete one with its disk files (`vmrun stop <vmx> hard`, `vmrun deleteVM <vmx>`, then its folder) only when it is broken or the owner asks.

### Windows VMs

Windows lab VM: `server/deploy/lab-win-vm.sh <name> <ISO>` (unattended, OOBE skipped, no sleep; setup runs as a SYSTEM startup task from a config ISO and reports each step to `server/deploy/lab-log-listener.py` on the host, port 8099; `lab-win-reconfig.sh <name>` applies a changed setup without reinstalling).

Windows Server lab VMs: `LAB_VMS=/f/LabVMs LOCALE=en-US IMAGE="Windows Server 2025 SERVERSTANDARD" KEY= GUEST_OS=windows2022srvNext-64 sh server/deploy/lab-win-vm.sh <name> <ISO>` (2022: `windows2019srvNext-64`); they have no VMware Tools IP at first, so find the address in `C:\ProgramData\VMware\vmnetdhcp.leases` by the VM's MAC. `lab-win-vm.sh` takes `IMAGE`, `KEY` and `GUEST_OS` for Windows Server evaluation ISOs.

### Linux VMs from cloud images

Lab VMs: `server/deploy/lab-vm.sh <name> <cloud image> [ubuntu|rocky]` (VMware NAT, cloud-init user `lab` with `.lab/vm_ed25519`, VMs in `F:\VirtualMachines\mydm-lab`). `FIRMWARE=efi` boots the image with UEFI, and `SECURE_BOOT=1` also turns on Secure Boot (both cloud images boot that way; the BPF LSM spike used it). Without VMware Tools, which cloud-init installs from the internet, `vmrun getGuestIPAddress` waits forever: read the address from the VM's serial console (`serial0.fileType = "file"` in the .vmx). Rocky ignores `VM_IP` and takes a DHCP address.

### Linux lab VMs mdm-ubuntu and mdm-rocky, rebuilt by PXE

The Linux lab VMs are installed with MyDM's own network install (owner, 6 Dec 2026), from a netboot server the owner keeps for reuse. It is not a leftover: don't delete the VM `mdm-labhost` or `F:\Development\mydm-lab\netboot`. The old host server's data (database `mdm_win7_pxe` in the Podman machine, `.lab-netboot` in the worktree `F:\Development\mydm-win7`) stays until a VM has been installed from the new one.

- **Server:** the container `mydm-lab-netboot` in the VM `mdm-labhost` (see "Lab server"): `sh server/deploy/lab-host-vm.sh start`, then from `F:\Development\mydm` `sh server/deploy/lab-netboot-run.sh up`; `down` and `lab-host-vm.sh stop` when the rebuild ends. Secrets are in `F:\Development\mydm-lab\netboot` (`admin.txt`, `vault-user.json`), the content store and the loaders in the VM (`/srv/lab/netboot`), the database is `mdm_netboot_lab` there. API http://192.168.243.10:18280, device 18281/18443, TFTP UDP 69. The VMs' DHCP entries must name it: `lab-pxe-dhcp.ps1` in an elevated PowerShell, once.
- **Boot setup:** boot profiles `Lab mdm-ubuntu` (image `ubuntu-24.04.4-live-server-amd64.iso`) and `Lab mdm-rocky` (image `Rocky-9.9-x86_64-minimal.iso`), both in device group `Lab VMs`, whose policy `Lab VMs baseline` rotates the `lab` account's password. Each profile creates admin account `lab` with the `.lab/vm_ed25519.pub` key and an SSH server. Agent releases: deb and rpm 0.9.716 (from `F:\Development\mydm-win7\agent\dist`).
- **ISOs:** `F:\VirtualMachines\mydm-lab\iso` (Ubuntu 24.04.4 live server; Rocky 9.9 minimal, checked against Rocky's CHECKSUM).
- **VMs:** `F:\VirtualMachines\mydm-lab\mdm-ubuntu` and `mdm-rocky`, registered in Workstation's library. BIOS firmware, 30 GB SATA thin disk, e1000e NAT, boot order `hdd,ethernet0`, 2 GB RAM (8 GB for the Ubuntu install, 4 GB for Rocky), VNC 5911/5912. Fixed MACs `00:50:56:3a:10:01` (ubuntu) and `00:50:56:3a:10:02` (rocky) match the VMware DHCP entries from `lab-pxe-dhcp.ps1`; addresses 192.168.243.133 and 192.168.243.136 (on 15 Dec 2026 `mdm-ubuntu` got 192.168.243.130: ask `vmrun getGuestIPAddress`). Installed state: user `lab` with `.lab/vm_ed25519` and NOPASSWD sudo (`/etc/sudoers.d/90-lab`), open-vm-tools and nftables, no agent.
- **Rebuild** (one VM at a time):
  1. Delete the old `disk.vmdk` and create a new one with `vmware-vdiskmanager -c -s 30GB -a lsilogic -t 0`.
  2. Unregister the host's old boot entry (`DELETE /boot/hosts/{id}`) and register the MAC again with `POST /boot/hosts {macs, profile_id, hostname}`. A host still linked to a device boots from local disk.
  3. Boot the VM. After it enrolls, read the `lab` password with `MDM_LAB_DIR=F:\Development\mydm-lab\netboot API=http://192.168.243.10:18280/api/v1 python server/deploy/lab-vault-view.py <device> lab`.
  4. Over SSH (Git's `ssh.exe`; Windows OpenSSH rejects the key file's permissions), add `/etc/sudoers.d/90-lab`, install open-vm-tools and nftables, grow the root logical volume on Ubuntu, disable firewalld on Rocky.
  5. Remove the agent package, `/var/lib/mydm` and the mdm-firstboot unit, so lab tests start without an agent, as with the old cloud-image VMs.
- **Pitfall:** registering or replacing an agent release changes the served `install.sh` and its SHA-256. Don't do that while an install is waiting at first boot, or its pinned hash check fails in a loop.
- **Desktop screenshots on mdm-ubuntu** (6 Dec 2026): the VM is a server install. For a GNOME tray shot, take a snapshot, install `ubuntu-desktop-minimal gdm3 gnome-shell-extension-appindicator fonts-ubuntu xdotool` (without `fonts-ubuntu` the shell draws AppIndicator menus with blank labels), turn on GDM autologin for `lab` on Xorg, and add a systemd-networkd file for `ens160` before rebooting: the desktop's netplan default asks for NetworkManager, which `--no-install-recommends` leaves out, and the network stays down. A demo policy's firewall then drops SSH, so drive the desktop over VNC (`server/deploy/lab-vnc-shot.py` has `{super}` and `{ctrlaltf3}`) and click the tray with `xdotool` from a terminal there. Revert and delete the snapshot afterwards.
- **Windows tray screenshots** (mdm-win11): `python server/deploy/lab-win-tray-shot.py <vm ip> <group id>` runs a copy of the branch's agent and tray against the lab server through an SSH tunnel and saves `windows-11-tray-menu.png`. The lab user must be signed in on the screen; take a snapshot first and revert it afterwards.
- **Step-by-step pictures of the tray and App Store** (GIFs in the guides): Windows with `server/deploy/lab-win-tour.py` on mdm-win11 (snapshot first, revert afterwards), Linux with `server/deploy/lab-linux-tour.py <pc> up <group id>`, `tour`, `down` (pc: `ubuntu-gnome`, `ubuntu-kde`, `ubuntu-cinnamon`, `rocky-gnome`). The Linux PCs are containers with a virtual screen and the real packages from `agent/dist`, enrolled in the lab server. Send each one **Unenroll** from the console before `down`, since the server retires a device only when its unenroll completes; remove the images (`localhost/mydm/linux-desktop-*`) afterwards. `python scripts/make-gif.py <tour folder> docs/images/<name>.gif` turns a tour into a GIF.

### Windows 7 and 8.1 VMs

Network installs and lab runs of the Windows 7, 8 and 8.1 agent (`docs/design/windows-7-8-and-8-1-agent.md`, "Lab findings") use the same netboot server, from the worktree `F:\Development\mydm-win7`:

1. Build with `CARGO_TARGET_DIR=C:\Users\yplo\.cache\mydm-win7-target` (target dirs stay on C:, F: is a USB disk), `-j2`, below-normal priority. The Windows 7 agent and tray: `MDM_WIN7_TARGET_DIR=C:\Users\yplo\.cache\mydm-win7-nightly-target MDM_AGENT_VERSION=0.9.<n> powershell -File agent\packaging\build-win7.ps1 -Arch x86_64 -Jobs 2`, then the MSI: `VARIANT=win7 MDM_AGENT_VERSION=0.9.<n> SIGN_P12=/src/.lab/codesign.p12 SIGN_PASS_FILE=/src/.lab/codesign.pass sh agent/packaging/build.sh msi agent/dist/win7-x86_64/mdm-agent.exe x86_64`. Every lab MSI needs a higher version (last used: 0.9.716).
2. Lab server: the netboot server above (DB `mdm_netboot_lab` in `mdm-labhost`, API `http://192.168.243.10:18280`, admin token `F:\Development\mydm-lab\netboot\admin.txt`). Register an MSI with `POST /api/v1/agent-releases/desktop?variant=win7`; on a VM it downloads from `http://192.168.243.10:18281/mdm/agent/<sha256>`.
3. VMs (one at a time, `vmrun -T ws start <vmx> nogui`): `F:\VirtualMachines\mydm-lab\mdm-pxe-win7` (VNC 5918) and `mdm-pxe-win81` (VNC 5919). Sign in with the MyDM tile as `alice.tan` / `Store-Lab-2026!` (Switch User, then the "Sign in with your work account" tile). Drive them with `server/deploy/lab-vnc-shot.py 127.0.0.1 <port> out.png --keys '...'`: VMware's VNC server ignores click positions, so use the keyboard (`{tab}`, `{shifttab}`, `{alttab}`, `{winr}`, `{winb}`, `{backspace}`, arrows); type paths with forward slashes or `Join-Path` (the typer loses some backslash sequences). The Windows 7 VM has VMware Tools 11.3.5 (deployed through the MyDM policy "VMware Tools (lab)"), 3D on in its .vmx and a `winsat formal` run, which is what turns Aero on.
4. A whole network install again: `python server/deploy/lab-win7-pxe-test.py --target 7|8.1 setup`, power the VM on, then `... watch` (7/7 expected).
5. Store seed for screenshots: `MYDM_WSL=podman-machine-default LAB=.lab-netboot DB=mdm_win7_pxe API=http://127.0.0.1:18280/api/v1 python server/deploy/lab-store-seed.py`.
6. A Windows 7 VM without network install: `server/deploy/lab-win7-vm.sh` (Windows 7 has no OpenSSH and no supported VMware Tools: the VM runs `lab-win7-setup.ps1`, then polls the host lab shell `lab-win7-shell.py`), `lab-win7-run.sh` and `lab-win7-test.py`; pick the edition with `INDEX` (index 1 of the multi-edition DVD is Home Basic, without BitLocker). `WIN=8.1` makes a Windows 8.1 Pro VM the same way from Microsoft's x64 DVD (prerequisites KB2919442, KB2919355 and WMF 5.1 KB3191564; not run yet).
7. VMware Workstation is in `C:\Program Files\VMware\VMware Workstation` since its last update. The lab scripts look there; with an older Workstation in `Program Files (x86)`, set `VMRUN`, `WS`, `VDM` or `VMW` where the script reads them.

When the Windows 7 and 8.1 follow-ups in `TODO.md` are done, delete the VMs `mdm-pxe-win7`, `mdm-pxe-win81`, `win7-prereq` and `win81-prereq` and their target dirs `C:\Users\yplo\.cache\mydm-win7-*` and `F:\Development\mydm-cache\win7-nightly-target` (keep the netboot server above).

## Android emulator

The Android SDK is at `%LOCALAPPDATA%\Android\Sdk`. Lab run against the shared server on 8080: `sh android/scripts/fresh-emulator-e2e.sh`. Feature tests are the `android/scripts/*-emulator-test.sh` scripts on the API 35 emulator. **Always pass the emulator serial to adb**: a real phone is sometimes attached. Shut the emulator down after a run (`adb -s emulator-5554 emu kill`). C: has no room for more system images: newer ones (Android 16 and 17, Google APIs x86_64) are unpacked in `F:\Development\mydm-lab\android-images\android-<level>\x86_64` from the zips on `dl.google.com` (SHA-1 checked against `sys-img2-4.xml`), and scripts that take `--image` (`android/scripts/dpm-spike-emulator-test.py`) make an AVD that points there.

## Container and load tests

`deploy/container-test.sh` deploys the image + PostgreSQL on a podman network, bootstraps signing and PKI (offline keys in `.lab/container`), and tests Debian and Rocky agent containers (one-liner, certificate login, policy, MQTT push, unenroll); `down` removes it.

Phase 1 exit test: `python server/deploy/lab-phase1-exit-test.py <static mydm-agent x86_64>` with `IMAGE` set to an image built from the commit under test (`agent/packaging/build.sh linux` with `ARCHES=x86_64` for the agent). On the podman network `mdmex` it starts PostgreSQL 17, the image (console on 127.0.0.1:18190 only) and an Ubuntu 24.04 client, runs `lab-setup.sh` into `.lab-exittest` (a fresh set every run), then checks enrollment over pinned TLS, a signed policy, a command over MQTT, a command by polling with port 8883 dropped by the client's firewall, renewal of an expired certificate through the recovery path, a Read-only token refused on publish, and a backup restored into a scratch database; it removes everything at the end (`--keep` leaves it, `--down` removes it). 14 Dec 2026: 19/19.

MQTT broker load: `sh server/deploy/lab-mqtt-load.sh [devices] [groups]` (heavy job; release build in a rust container, own database `mdm_mqtt_lab`, ports 18960/18963; `clean` removes it) connects that many simulated devices with their own client certificates and prints connect rate, broker memory and CPU, and push latency; the phase 0 run held 20,000 (`docs/design/messaging-and-push-mqtt.md` "Load spike"). Run it again after changing `mdm-broker`.

SAML against Keycloak: `sh server/deploy/lab-saml-keycloak.sh` (needs `DATABASE_URL` for the dev database) starts Keycloak 26.4 in the root Podman store on 127.0.0.1:18480 (admin password generated into `.lab/saml-keycloak-admin`, handed over through the environment), runs the ignored test `mdm-device/tests/saml_keycloak.rs` (realm, person, SAML client requiring signed requests, sign-in through the login form, replay, ForceAuthn step-up), then removes the container, the image and the password (`KEEP_IMAGE=1` keeps the image; `up`, `test`, `down` run one step). 6 Dec 2026: passes.

## Yocto Project images

Yocto Project (`yocto/README.md`): `sh server/deploy/lab-yocto-test.sh build` builds the static agent and `mydm-image-minimal` with kas in podman (build directory in the podman volume `mydm-yocto`, downloads and shared state in `F:\Development\mydm-yocto-cache`, 4 threads at nice 10; the first build pulls the public shared state from sstate.yoctoproject.org), `test` boots it in QEMU against the lab server (guest sees the host as 10.0.2.2:8443, SSH on host port 2222), `clean` removes volume and caches. The build is a heavy job (one at a time). Agent code that must behave differently in an image checks `crate::image::built_in` (the recipe's marker), never the distribution name.
