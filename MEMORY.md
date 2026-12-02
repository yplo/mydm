# MEMORY.md — working notes for agents

Facts a new session would otherwise have to ask the owner again: the lab, the folders of parallel threads, owner preferences and gotchas. Conventions belong in `AGENTS.md`, open work in `TODO.md`. Update this file in the same change when a fact here changes (AGENTS.md §2 rule 6). Never put secrets here: they live in `.lab/` (git-ignored).

_Last updated: 30 Nov 2026._

## Owner's preferences and decisions

- Test environments: VMware Workstation for Windows and Linux VMs, Android Studio's emulator for Android, Podman (Docker-compatible) for containers, PostgreSQL in a container everywhere (it is the deployment target).
- Git: GitLab (`origin` = `gitlab`) gets every push; GitHub (`github`) only at milestones. Feature branches, merged then deleted (AGENTS.md §2 rule 3).
- Run the lab **one machine at a time** (a blue screen on 26 Nov 2026 under load): one lab VM, the emulator or one heavy container build at once, besides PostgreSQL.
- Priority order for lab work: headless Linux, then Windows, then Android.
- New server features never break older agents (AGENTS.md §2 rule 5). Example: the app store became a new setting type `desktop.store_app@1` instead of an `available` value in `desktop.applications@1`.
- QR codes: dark modules on white with a quiet zone, payloads as short as possible (AGENTS.md §5).
- The Android agent is Java, never Kotlin.

## Actions that need the owner's explicit OK

The auto-mode permission guard blocks these; ask in the thread and wait:

- Downloading third-party binaries (e.g. netboot.xyz loaders and wimboot, cloud images, wsusscn2.cab) and `winget` installs on the PC.
- Installing or upgrading software on the lab VMs, creating lab VMs, stopping `mdm-win11`, wiping the emulator.
- Pushing to GitHub and deleting branches on GitLab.
- Anything on the real phone that is often attached over adb (always pass `-s emulator-5554`).
- Touching the owner's own VMs in `D:\VirtualMachines` (never lab machines).

## Lab machines

| Machine | Address | Notes |
| --- | --- | --- |
| Host on VMnet8 | 192.168.243.1 | VMs reach it despite the firewall block rules for other networks |
| `mdm-ubuntu` | 192.168.243.130 | Ubuntu 24.04 cloud image, user `lab`, key `.lab/vm_ed25519` |
| `mdm-rocky` | 192.168.243.131 | Rocky 9 cloud image, same user and key |
| `mdm-win11` | 192.168.243.132 | Windows 11 25H2, no VMware Tools: use SSH (`lab@…`, default shell PowerShell). Boots from `disk-merged.vmdk` after a disk repair on 29 Nov; old chain files and `backup-pre-repair\` stay until the owner says they can go |
| Owner's `Windows 11 x64` | 192.168.243.129 | **Not a lab VM**: the owner's own build VM (`D:\VirtualMachines`, encrypted), home of GitLab runner 11 (tag `windows`). Only the owner signs in or changes it; agents check the runner through the GitLab API with `GITLAB_TOKEN` (AGENTS.md §5 "Windows runner") |
| Emulator `mdm35` | `emulator-5554` | API 35 google_apis x86_64, hand-written AVD in `~/.android/avd/` |

- Lab VMs live in `C:\VirtualMachines\mydm-lab` (scripts `server/deploy/lab-vm.sh`, `lab-win-vm.sh`). C: can fill up: check free space before a snapshot of a running VM (a snapshot at 0 MB free left `mdm-win11` needing consolidation).
- Before `vmrun start`, check host memory (the owner's own VMs often run too) and ask the coordinator whether another thread is using the VM: a VM found powered off may have been stopped on purpose.
- `mdm-win11` has no VMware Tools, so `vmrun stop … soft` fails: shut it down over SSH (`Stop-Computer -Force`) and wait for `vmrun list` to drop it (2 Dec 2026). Its display adapter (VMware SVGA on Microsoft Basic Display) is a good driver-update target: the catalog has Broadcom's 9.17.x driver for it (`server/deploy/lab-win-drivers-test.py` installs and rolls it back).
- On Windows, `Win32_PnPSignedDriver` can keep listing a device's old driver after `pnputil` replaced it; read live device properties (`Get-PnpDeviceProperty`, CIM `GetDeviceProperties`) instead.
- Interactive sign-in on `mdm-win11` for per-user tests: set Winlogon `AutoAdminLogon=1` and `DefaultPassword` from `.lab/win-lab.pass` (over SSH stdin), reboot, then reset both afterwards.
- Testing a second server build against a VM without disturbing the shared lab: own database and ports, an SSH reverse tunnel (`ssh -R 18181:127.0.0.1:8181 lab@vm`; the host firewall only admits the main `mdm-device.exe`), and a separate agent copy with `--dir C:\ProgramData\MDM-<topic>`; unenroll it with `keep_agent: true`.
- After `POST /keys` and activating a key, sign a **new** key manifest, or agents still see the key as "next".

## Parallel threads and their folders

Each feature branch has its own folder and cargo target dir (D: filled up on 27 Nov; target dirs live on C:). Ports and databases are per thread so test servers don't collide.

| Folder | Branch | Target dir / test server |
| --- | --- | --- |
| `D:\Development\mydm` | `main` | `server/target` (release builds for packaging), tests in `C:/mydm-target/test`; **the lab server is the container `mydm-lab`** (image `localhost/mydm/mdm:lab` built from main, `server/deploy/lab-container.sh build|up|down|logs`, since 30 Nov 2026) on 8080/8081/8443/8883 with the lab database `mdm` and `.lab` secrets; `lab-run.sh` (native) only when the container is down |
| `mydm-apk-feeds` (removed after push, 2 Dec 2026) | `feature/apk-feeds` | Alpine feeds. Test server `server/deploy/lab-apk-run.sh up|down` (API 18990, device 18991, DB `mdm_apk_lab`, secrets `.lab-apk/`), device = podman container `mydm-apk-lab` (alpine, sshd on 127.0.0.1:2223, reverse tunnel to 18991), run `python server/deploy/lab-alpine-apk-test.py <static agent> [pkg] [3.23|3.22]`; static agent from `ARCHES=x86_64 MDM_AGENT_TARGET_VOLUME=mydm-apk-agent-target sh agent/packaging/build.sh linux`. To resume: `git worktree add ../mydm-apk-feeds feature/apk-feeds` |
| `mydm-win7` | `feature/win7-agent` | `C:/Users/yplo/.cache/mydm-win7-target`, DB `mdm_win7_lab`; Windows 7 Ultimate lab VM. Ready, waits for the owner's approval in the merge thread |
| `mydm-names2` | `feature/mydm-names-more` | `C:/Users/yplo/.cache/mydm-names2-target`; waits for an upgrade lab run |
| `mydm-android-helpdesk` | `feature/android-helpdesk` (local, not pushed) | Android Help card; its thread is working on it |
| `mydm-android-material` | `feature/android-material` | Material Design 3 screens, 1 Dec 2026; needs rework on top of main (TODO.md section 1) |
| `mydm-diskenc`, `mydm-policy-merge` | none | Empty leftovers some process keeps open; delete them when nothing holds them |

Every other branch folder was merged and removed (last pass 3 Dec 2026), with its target dir and test database (rule: AGENTS.md §2 rule 3).

Other Claude sessions (desktop threads and a Claude CLI agent) often work in these folders and in the main checkout at the same time: before merging or editing docs on main, check `git status`, recent commits and running sessions (`ListAgents`), and tell them what you are merging (`SendMessage`).

Lab VMs reach the container through `server/deploy/lab-container-portproxy.ps1` (run once as administrator: netsh portproxy 192.168.243.1:8081/8443/8883 to 127.0.0.1 and a firewall rule for 192.168.243.0/24; `-Remove` undoes it). After changing main, rebuild the image and `up` again. Port 18080 is taken by a WSL relay. Running `cargo test` while another thread tests against the same PostgreSQL can fail sqlx test-database setup ("being accessed by other users"): rerun, it isn't a code failure.

## Gotchas on this PC

- Branding lab (2 Dec 2026, branch `feature/branding-images`): on Windows 11 Pro the Personalization CSP's lock screen registry values give a **black lock screen** and its WMI bridge (`MDM_Personalization`) answers status 7; only the user's own lock screen (WinRT, set by the tray) works there, and `NoChangingLockScreen` blocks that too. Task Scheduler won't start a `.scr` directly (0x80070002): use `cmd /c`. VNC screenshots of `mdm-win11` need `RemoteDisplay.vnc.*` in its .vmx while it is off (remove afterwards) and Winlogon autologon for desktop shots (reset after). The `mdm-ubuntu` server image has Plymouth's script plugin but no label plugin or fontconfig: a graphical Plymouth theme there makes `update-initramfs` fail (hook runs `fc-cache`), and it has no `plymouth-set-default-theme` (Debian uses the `default.plymouth` alternative). With `plymouth-themes` installed (snapshot, then reverted) the theme renders, but only through `plymouthd --ignore-serial-consoles`: the VM's `console=ttyS0` makes Plymouth fall back to text, and as a BIOS VM it has no early display driver either. The emulator's agent is also a home app: `cmd package set-home-activity com.google.android.apps.nexuslauncher/.NexusLauncherActivity` before home-screen shots.
- Disk space: C: (1.4 TB) and D: (512 GB) both ran out on 30 Nov 2026 with many threads building at once; cargo, npm and gradle then fail with "not enough space" (os error 112), link.exe with exit code 1102, and a killed build can leave a corrupt target dir (start a fresh `CARGO_TARGET_DIR`). Check `df -h /c /d` before heavy builds and delete the target dirs and `node_modules` of merged branches first.

- Global `core.safecrlf=true`: `git add` aborts on CRLF files. rustfmt and Python here may write CRLF: strip `\r` (`sed -i 's/\r$//'`) before committing. Install scripts under `server/crates/mdm-core/scripts/` are hash-checked byte for byte (`-text` in `.gitattributes`).
- Rust is in `~/.cargo/bin`, Node in `C:\Program Files\nodejs`; Gradle needs JDK 17 (`JAVA_HOME`), not the JDK first on PATH.
- Podman: start the machine from Podman Desktop (or a process outside the tool shell). Started from a tool shell, its API pipe `\.\pipe\podman-machine-default` dies with the shell and Podman Desktop shows no containers; fix by `podman machine stop` then start it from a scheduled task or Podman Desktop. `server/deploy/dev-db.sh` now creates `mdm-db` as a persistent `--restart unless-stopped` container (30 Nov 2026), so it returns at once and survives machine restarts.
- Replacing `mdm-agent.exe` on a VM: stop the service and kill the process first.
- App store lab (3 Dec 2026, branch `feature/store-app`): over SSH to `mdm-win11` a `\\.\pipe\…` name loses one backslash level (double every backslash, `SAFE` in `lab-win-store-test.py`); lab `.ps1` files need `-ExecutionPolicy Bypass`; for screenshots in the user's session use Winlogon autologon plus `powercfg` monitor timeout 0 and CONSOLELOCK 0 (else the shot is the lock screen), then reset autologon; a second `mdm-tray --show-menu` exits while the VM's own tray runs. A C++/WinRT app built with the default `/MD` doesn't start on the lab VMs (no VC++ redistributable): use the hybrid CRT. In Git Bash set `MSYS_NO_PATHCONV=1` before `adb … /sdcard/…`. The Android store isn't exported: open it from the status screen's **App store** button. `mdm-ubuntu`'s clock was 8 h off at boot until NTP caught up.
- Linux kernel checks without a lab VM: a privileged container in the Podman machine runs fanotify (`podman run --privileged … rust:1-bookworm cargo test -p mdm-agent --lib fanotify -- --ignored`), with the target in its own volume (`mydm-appctl-target`, remove it when the branch is merged). Found there (2 Dec 2026): the kernel opens the dynamic loader for execution on every start, and dpkg lists usr-merged files under `/bin`.
- Agent PowerShell on Windows must work in Constrained Language Mode once App Control for Business enforces (no `[Convert]`, `[Text.Encoding]`, `[xml]`, method calls on non-core types): hand data over in files, read event logs with `wevtutil` (found 2 Dec 2026). A lab run that re-runs the same program in audit mode sees no new Code Integrity event until a restart: make the file unique per run.
- A worktree's `console/node_modules` can be a junction to the main checkout's (`mklink /J`) when `package.json` is the same: saves space on D:.
- The Ubuntu 24.04 cloud image on `mdm-ubuntu` ships the `telnet` client, so CIS "telnet not installed" fails there; `lab-compliance-test.sh` checks the NIS client instead.
- msitools' wixl ignores `AllowSameVersionUpgrades`: every lab MSI needs a higher version.
- GitLab pipelines sometimes fail with HTTP 500 during clone: retry the job.
- Network boot lab (30 Nov 2026): test server from `D:\Development\mydm-netboot` (`sh server/deploy/lab-netboot-run.sh`; DB `mdm_netboot`, api 18280, device 18281/18443, TFTP UDP 69 on 192.168.243.1; secrets and 12 GB of ISOs in `.lab-netboot/`); loaders in `D:\Development\mydm\.lab\netboot`; VMs `mdm-pxe-ubuntu` (MAC 00:50:56:3a:10:01, 8 GB: the Ubuntu installer holds the 3.2 GB ISO in RAM) and `mdm-pxe-win` (00:50:56:3a:10:02) with VMware DHCP entries from `lab-pxe-dhcp.ps1` (`-Remove` undoes) and VNC 5911/5912 for `lab-vnc-shot.py` (screenshots, keys; `bios.forceSetupOnce` + keys picks EFI Network). Windows PXE VM: give it a **SATA** disk, not NVMe. C: and D: are one budget NVMe SSD; when it is nearly full it stalls writes for 8–10 s, the VM's virtual NVMe controller resets and DISM fails with error 999 (in-page) or 433 (1 Dec 2026, twice; the SATA run went through). After the image, the VM may land in the firmware boot menu with no Windows Boot Manager entry: pick the SATA disk once. Screenshots for `docs/NETBOOT.md` were taken on 1 Dec 2026 from `D:\Development\mydm-netboot-docs` (VMs in `D:\LabVMs`). Windows Firewall keys its rules on the exe path: a new `CARGO_TARGET_DIR` makes Windows ask again, and a cancelled prompt adds an inbound Block rule for that path (1 Dec 2026, `mydm-netboot-ui-target`); reuse a path already allowed (e.g. `C:/Users/yplo/.cache/mydm-netboot-docs-target/debug`) or ask the owner. The netboot.xyz loader has IPv6 built in: on VMnet8 it reports a link-local `fe80::` address.
- Lab VM `mdm-win-admin` (Windows 11, 192.168.243.135) lives in `D:\LabVMs\mdm-win-admin` (C: was nearly full), registered in Workstation; branch test server for it: DB `mdm_admin_lab`, ports 18580/18581, secrets in `mydm-elevation/.lab-admin`; the VM reaches the server only through an ssh reverse tunnel (`lab-win-admin-test.sh` opens it). VMware once crashed it on reboot with four other VMs running.
- Branch test servers started with `server/deploy/lab-run.sh` and their own `LAB=` dir: once that dir has `ca_sha256.txt` (after `lab-setup.sh`), lab-run.sh also opens `0.0.0.0:8443` (device TLS) and `0.0.0.0:8883` (broker), the main lab's ports. Always set `MDM_DEVICE_TLS_LISTEN` and `MDM_BROKER_LISTEN` to your own 127.0.0.1 ports, and stop the processes (`mdm-device`, `mdm-broker` keep running when the shell dies) when done (1 Dec 2026).
- rpm feeds lab (2 Dec 2026, `D:\Development\mydm-rpm-feeds`): `server/deploy/lab-rpm-run.sh up|down` (API and console 18980, device 18981, DB `mdm_rpm_lab`, `.lab-rpm/`), then `python server/deploy/lab-linux-rpm-test.py 192.168.243.131 agent/dist/mdm-agent-<v>-x86_64` (`KEEP=1` leaves the app installed for screenshots; clean the VM by hand afterwards). `mdm-rocky` has no EPEL repository, so an EPEL package only arrives through the MDM. dl.fedoraproject.org closes idle kept-alive connections, which reqwest saw as "connection closed before message completed" until feed GETs were retried once.
- Yocto lab (1 Dec 2026, `D:\Development\mydm-yocto`, branch `feature/yocto`): `server/deploy/lab-yocto-test.sh build|test|clean`. kas 5.5 image `ghcr.io/siemens/kas/kas:latest` in the Podman machine, build directory in the podman volume `mydm-yocto` (inside the machine's `ext4.vhdx` on C:, which does not shrink when files are deleted: the volume's size stays on C:), downloads and sstate in `D:\Development\mydm-yocto-cache`. QEMU runs in a kas container named `mydm-yocto-qemu` with `/dev/kvm` (mode 666 in the machine). poky is no longer published after walnascar: from whinlatter on, use openembedded-core + meta-yocto + bitbake. QEMU runs with `snapshot` and the test resets `/var/lib/mdm` first (earlier runs had written into the image). The first build pulled nothing from sstate.yoctoproject.org (0 of 2055) and took about 3 h; an interrupted build left a broken util-linux-native object (fix: `bitbake -c clean util-linux-native` in a kas shell). Volumes and cache were removed after the run (2 Dec 2026); a new build starts from scratch (`build`, about 3 h).
