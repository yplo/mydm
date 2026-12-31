# mdm-agent: Windows and Linux agent

One signed binary (`mydm-agent`) that runs as the Windows service `MyDMAgent` (SYSTEM) or the systemd unit `mydm-agent.service` (root): enrollment with a pinned server, signed policy sync and verification, the plugins that apply each setting type with undo, commands, inventory, self-update with rollback, the credential vault, temporary admin rights, app control, the local socket for the user's apps (`agent_local@1`) and the sign-in socket (`agent_signin@1`).

Plugins implement the `Plugin` trait (`plugins/mod.rs`: `name`, `majors`, `platforms`, `apply`, `remove`) and reach the OS only through the `Sys` trait, so each is tested against `FakeSys`. `plugins::all()` lists them; [`ARCHITECTURE.md`](../../ARCHITECTURE.md) §8.4 maps every setting type to its plugin.

<!-- toc:begin -->
**Contents**

- [Build and test](#build-and-test)
- [See also](#see-also)
- [Modules](#modules)
<!-- toc:end -->

## Build and test

A member of the server workspace:

```sh
cd server
cargo build -p mdm-agent
cargo test -p mdm-agent                       # unit tests with FakeSys
DATABASE_URL=… cargo test -p mdm-agent --test e2e   # against the real server code
cargo run -p mdm-agent -- about     # version, copyright, licence, project link (notices: the whole NOTICE)
```

`tests/`: `e2e`, `vault`, `bitlocker`, `disk_encryption`, `admin_access`, `compliance`, `updates`, `uac_tile`. Packages: [`agent/packaging`](../packaging/README.md).

## See also

[`agent/README.md`](../../agent/README.md) (commands, state, names on devices, the sync round); [`docs/WINDOWS-LINUX.md`](../../docs/WINDOWS-LINUX.md).

## Modules

Generated from each file's own doc comment by `python3 scripts/doc-tables.py --write` (CI checks it with `--check`).

<!-- modules:begin -->
| File | What it holds |
| --- | --- |
| `account_picture.rs` | The caller's own Windows account picture from settings sync (docs/design/user-settings-sync.md, "Pictures"; `agent_local@1` `usersync_set_account_picture`). |
| `admin_access.rs` | Temporary admin rights on the device (PLAN.md, "Temporary admin rights"; docs/contracts/v1.md §18; setting `desktop.temporary_admin@1`). |
| `aero.rs` | Aero on Windows 7 (owner, 5 Dec 2026: "Run winsat to enable aero on first run"). |
| `agent.rs` | Enrollment, the sync round and the run loop (PLAN.md, "Agent core"; README phase 5). |
| `app_control/applocker.rs` | AppLocker policies for app control on Windows (PLAN.md, "Application allow and block lists (app control)", `enforcement.windows: applocker`). |
| `app_control/linux.rs` | App control on Linux (PLAN.md, "Application allow and block lists (app control)", "Linux enforcement with eBPF"): |
| `app_control/mod.rs` | App control on Windows and Linux (PLAN.md, "Application allow and block lists (app control)"; setting `desktop.app_control@1`, rules in `mdm_core::app_control`). |
| `app_control/windows.rs` | App control on Windows (PLAN.md, "Application allow and block lists (app control)"): |
| `app_elevation.rs` | `windows.app_elevation@1` on the device (docs/design/app-elevation.md, contract §87; owner approved 30 Dec 2026, risk accepted). |
| `app_files.rs` | The programs in an app's own folders on Windows (docs/design/app-provenance-tracing.md, "Changed and new files"; security path). |
| `app_icons.rs` | Icons of installed apps (docs/contracts/v1.md §62): each app of the inventory's app list that has an icon gets its SHA-256, and the pictures the server asks for are sent. |
| `app_origin.rs` | Which installed apps this agent installed itself, and for which catalog app (docs/design/app-provenance-tracing.md, "Step 1: install-origin trust in app control"). |
| `appstore.rs` | The desktop app store (PLAN.md, "App lifecycle and internal app store"; "Optional settings view and app store (Windows and Linux)"). |
| `archive.rs` | Unpacking archive apps and the folder links they use (`plugins::archive_apps`, docs/design/archive-apps-and-script-packages.md). |
| `bitlocker.rs` | BitLocker recovery keys in the credential vault (docs/contracts/v1.md §15; PLAN.md, "Remote unlock and password reset", disk recovery key). |
| `cert.rs` | Device certificate lifecycle on the agent (PLAN.md, "Expired certificates and reconnecting"): renew at 70 % of the lifetime with a new key, and when the server no longer accepts the certificate (expired while the device was away), use the … |
| `clock.rs` | Wrong device clocks and signed server time (docs/contracts/v1.md §33; shared rules in `mdm_core::signed_time`). |
| `compliance.rs` | Compliance checks on this device: the agent's [`Probe`] for the shared compliance engine (`mdm_core::compliance`), and a local audit of a profile file (PLAN.md, Compliance configuration: "Check types the agent understands"). |
| `compliance_profile.rs` | The setting `desktop.compliance_profile@1` (docs/contracts/v1.md §20; PLAN.md, Compliance configuration): test the device against a profile from the signed policy, in audit or enforce mode, and keep the result for the server. |
| `contact_loss.rs` | A long time without contact (`mdm.contact_loss@1`, contract §57; rules in `mdm_core::contact_loss`). |
| `containers.rs` | Container engines inventory for Windows and Linux (PLAN.md, Device inventory and change history: container engines): the engines, how each runs, and their containers and images. |
| `containers/kubernetes.rs` | Kubernetes clusters in the container inventory: the cluster this device is a node of (k3s, RKE2, kubeadm and other plain Kubernetes, MicroK8s, k0s, MicroShift), and clusters that run in containers or a virtual machine on it (kind, k3d, … |
| `containers/runtimes.rs` | Container runtimes other than Docker and Podman in the container inventory: |
| `content.rs` | Content cache (README phase 5, Core: content cache): packages that desktop, Windows and Linux settings reference by SHA-256 (`value.mdm.sha256`) are downloaded once from `/device/v1/content/{sha256}`, checked against their hash and kept in … |
| `cpu.rs` | The device's own processor architecture, for packages built for another CPU (`mdm_core::arch`). |
| `credentials.rs` | Rotating local admin passwords with the credential vault (PLAN.md, "Credential vault: rotating device admin accounts"; docs/contracts/v1.md §13). |
| `desktop_app.rs` | The App Store and the MyDM window as an app of the desktop itself (docs/design/ native-linux-apps.md): `mydm-agent-gnome`, `mydm-agent-kde` and `mydm-agent-xfce`, each for the desktops found on this machine. |
| `device_setup.rs` | Automatic setup of what a setting needs (`mdm.device_setup@1`, docs/contracts/v1.md §48; `mdm_core::device_setup`). |
| `device_sso.rs` | Silent single sign-on, the agent's part (contract §41; docs/design/identity-sso-and-sign-in-security.md, "Silent SSO on managed devices (device-bound)" and "The OS sign-in starts the SSO session"). |
| `discovery.rs` | The signed discovery document (docs/contracts/v1.md §8; docs/design/versioned-apis-and-backward-compatibility.md "Discovery"). |
| `disk_encryption.rs` | Disk encryption and pre-boot authentication (docs/contracts/v1.md §22; setting `mdm.disk_encryption@1`, rules in `mdm_core::disk_encryption`). |
| `driver_store.rs` | Removing driver packages Windows no longer needs (`windows.driver_cleanup@1` and the command `driver_cleanup`; docs/design/driver-cleanup.md, docs/contracts/v1.md §76). |
| `drivers.rs` | Hardware for driver updates (PLAN.md, "Driver updates from Windows Update"): present Plug and Play devices on Windows with their hardware and compatible IDs and the driver each uses, reported as the inventory section `pnp_devices`. |
| `drivers_unix.rs` | Hardware for driver updates on Linux and FreeBSD (docs/design/driver-updates-on-every-platform.md): PCI and USB devices with the ID the kernel matches drivers by, the kernel module bound to each, the package that installed that module and … |
| `ebpf/boot.rs` | Turning BPF LSM on at boot (`desktop.app_control@1` `linux.ebpf_boot`, docs/design/linux-enforcement-with-ebpf.md "Turning BPF LSM on"): `bpf` is added to the kernel's `lsm=` list, keeping every module that runs now in its order, through … |
| `ebpf/btf.rs` | A small reader of the kernel's BTF (`/sys/kernel/btf/vmlinux`): where a field sits in a kernel structure, and how many parameters a function takes. |
| `ebpf/engine.rs` | Loading the BPF LSM programs with Aya, their self-test, and the maps the agent fills (docs/design/linux-enforcement-with-ebpf.md, "Build spec"). |
| `ebpf/mod.rs` | eBPF on Linux (docs/design/linux-enforcement-with-ebpf.md, "Build spec"): what the kernel supports (inventory section `kernel_security`), and the BPF LSM programs of `agent/mdm-ebpf`: loaded once, proven to run, then fed by the agent: … |
| `elevate.rs` | Windows: the program a pending administrator prompt is for, and starting a program elevated as a user without their password (`desktop.temporary_admin@1` `uac_tile`, the Ask IT tile; docs/contracts/v1.md §18, PLAN.md "Temporary admin … |
| `erase.rs` | Erasing this computer on a signed `wipe` (docs/contracts/v1.md §53, docs/design/erase-windows-and-linux-devices.md). |
| `fido_hid.rs` | The security keys plugged into this machine, opened as FIDO HID devices (usage page 0xF1D0) for `mdm_core::fido` (contract §35.9): `/dev/hidraw*` on Linux, HID device paths on Windows (the agent runs as SYSTEM, which Windows lets open FIDO … |
| `fwupd.rs` | Talking to fwupd on Linux (docs/design/linux-firmware-updates-fwupd.md): the inventory section `firmware`, installing one file, fwupd's own sources, and the book of what this agent wrote. |
| `games.rs` | Inventory section `games` (docs/design/games-inventory.md): what Steam, Epic Games, GOG and the Xbox app have installed. |
| `host_name.rs` | Changing the computer's own host name (command `set_hostname`, docs/contracts/v1.md §65). |
| `image.rs` | Agents built into a device image: Yocto Project and other embedded Linux builds (`yocto/meta-mydm`, PLAN.md "Embedded Linux (Yocto Project)"). |
| `install_plan.rs` | Install plans on the desktop agent (`mdm.install_plan@1`, docs/contracts/v1.md §38; `mdm_core::install_plan`). |
| `install_prompts.rs` | Asking the person before an update closes an app or the computer restarts, on Windows and Linux (`mdm.install_prompts@1`, docs/contracts/v1.md §56; docs/design/progress-and-notifications-on-devices.md, "Build spec: install prompts on … |
| `install_prompts_tests.rs` | Tests of `install_prompts.rs`: who is asked, what an answer does, and that every wait ends. |
| `install_trace.rs` | Which programs an installer the agent runs writes (docs/design/app-provenance-tracing.md, "Install trace"; security path: app control allows traced programs of an approved app). |
| `inventory.rs` | Inventory for Windows and Linux (PLAN.md, "Device inventory"): the same sections as Android (`hardware`, `os`, `apps`, `security`, `network`, `mdm`), plus `security_tools`, `containers` and `pnp_devices` (Windows, Linux, FreeBSD), sent … |
| `kept.rs` | Unenroll that keeps the hardening (docs/contracts/v1.md §21; PLAN.md, Unenrollment, mode "Release"): the `unenroll` command with `params.settings: "keep"` leaves the security settings in place and removes only what works while the device … |
| `kiosk_unlock.rs` | Offline codes on Windows and Linux (docs/contracts/v1.md §10 and §27): leaving a kiosk and unenrolling with no network, with the same `unlock@1` codes as Android, and break-glass codes. |
| `lib.rs` | MyDM agent for Windows and Linux (README phase 5; PLAN.md, "Agent core"). |
| `local.rs` | The local socket for the user's apps (`agent_local@1`, `mdm_core::local`; PLAN.md, "Optional settings view and app store", "How it works"). |
| `main.rs` | Binary entry point: reads the environment and starts the program. |
| `names.rs` | The names the agent's packages, files and service carry on a device (AGENTS.md "Names on devices"): everything a person sees is `mydm-…`. |
| `net.rs` | HTTPS to the device API (PLAN.md, "Agent core": pinning, mTLS). |
| `netcheck.rs` | The network troubleshooter on Windows, Linux and FreeBSD (docs/design/network-troubleshooter.md; rules in `mdm_core::netcheck`): diagnostics, and a ladder that relaxes MyDM's own settings one step at a time until MyDM answers. |
| `network.rs` | Network changes (docs/design/messaging-and-push-mqtt.md, "Retry early"): new Wi-Fi, a cable plugged in, a VPN coming up. |
| `network_boot.rs` | Starting this computer from the network once, for an approved reinstall (command `network_boot_once`, docs/contracts/v1.md). |
| `network_boot_tests.rs` | — |
| `overwrite.rs` | What Windows' own reset leaves behind when a computer is erased (docs/contracts/v1.md §53, docs/design/erase-windows-and-linux-devices.md "What the reset leaves"). |
| `password_reset.rs` | Remote password reset on Windows and Linux (docs/design/remote-unlock-and-password-reset.md; docs/contracts/v1.md §40). |
| `pe.rs` | `mdm-agent pe-install`: the Windows half of a network install, run inside Windows PE (PLAN.md, Network boot installs and recovery (PXE): Answer files per OS). |
| `plugins/admin_templates.rs` | `windows.admin_templates@1`: Administrative Template policies by name (docs/contracts/v1.md §16; PLAN.md, "Windows group policy without a domain"). |
| `plugins/agent_config.rs` | `mdm.agent_config@1`: the agent's own numbers (poll interval, backoff). |
| `plugins/applications.rs` | `desktop.applications@1`: install, update or remove one application from a package in the content store (PLAN.md, Plugins: apps; README phase 5 exit test "install a catalog app"). |
| `plugins/applications/by_hand.rs` | Copies of an app that MyDM didn't install: someone installed them by hand, or something else did. |
| `plugins/applications/choice.rs` | What a policy does with an older and a newer version of an app that is there (docs/design/app-version-choices.md, contract §81). |
| `plugins/applications/components.rs` | What an app needs, installed before it (`mdm.components` of the app setting types, docs/design/app-dependencies.md): the Visual C++ runtime, .NET and other packages the server put into the app's own signed setting, in the order to install … |
| `plugins/applications/package_set.rs` | Linux apps that bring what they need (`mdm.package_sets`, docs/design/app-dependencies.md "Linux packages"): the server sends, per distribution release, every package the app may need. |
| `plugins/applications/protect.rs` | Uninstalling an app is blocked where the policy says so (`when_uninstalled: block`, docs/design/app-version-choices.md, contract §81). |
| `plugins/applications/registered.rs` | What an EXE installer really wrote under Apps and features, where a feed only knows the package's title and version (docs/design/app-lifecycle-and-internal-app-store.md, "What an installer registers"). |
| `plugins/applications/registered_tests.rs` | Tests of `registered`: catalog apps whose installer registers another name or version. |
| `plugins/applications/scope.rs` | Whom a Windows app is installed for: everyone, one person, or only the system account (docs/design/install-scope-mismatch.md, contract §70). |
| `plugins/archive_apps.rs` | `windows.archive_app@1`: apps that come as a zip file or a single program (docs/design/archive-apps-and-script-packages.md). |
| `plugins/branding.rs` | `desktop.branding@1`: the organisation's images on Windows and Linux (PLAN.md, "Branding images"): desktop wallpaper, lock screen, a Windows screensaver, a Linux boot splash and the Windows "About" logo and support details. |
| `plugins/ca_certificates.rs` | `desktop.ca_certificates@1`: CA certificates in the machine trust store (PLAN.md, Plugins: certificates with Windows system and user scopes; this is the machine scope). |
| `plugins/conf.rs` | Editing configuration files the agent shares with the system: the agent's lines live in one marked block at the end, and lines it overrides are commented out with a marker, so removing the setting gives back the file exactly as it was. |
| `plugins/container_update.rs` | `linux.container_update@1`: moves a container somebody made with Docker or Podman to the approved image and keeps everything else about it (docs/design/helm-and-container-updates.md, "Containers"; contract §80). |
| `plugins/device_sso.rs` | `desktop.device_sso@1` (contract §41): browsers pick the device-user certificate by themselves at the server's certificate sign-in address, and only there (`AutoSelectCertificateForUrls` of Chrome, Edge and Chromium). |
| `plugins/directory_signin.rs` | `linux.directory_signin@1`: sign in to Linux with directory accounts (contract §39; docs/design/identity-sso-and-sign-in-security.md, "Linux sign-in"). |
| `plugins/driver_packages.rs` | `desktop.driver_package@1`: one driver package from a feed on Linux or FreeBSD, installed where the device has hardware it serves, or held for a block (docs/design/driver-updates-on-every-platform.md). |
| `plugins/driver_updates.rs` | `windows.driver_updates@1`: install the driver updates approved for the device's group from the MDM's content store, and roll them back (PLAN.md, "Driver updates from Windows Update"). |
| `plugins/firewall.rs` | `desktop.firewall@1`: the host firewall on, a default for incoming connections, and allow and block rules (PLAN.md, Plugins: firewall). |
| `plugins/firmware_updates.rs` | `linux.firmware_updates@1`: install the firmware approved for the device's group through fwupd (docs/design/linux-firmware-updates-fwupd.md). |
| `plugins/freebsd.rs` | FreeBSD settings (docs/design/freebsd-agent.md): `freebsd.sysctl@1`, `freebsd.rc_conf@1`, `freebsd.pf@1` and `freebsd.updates@1`, and the FreeBSD side of the reused `desktop.` types (`desktop.password@1` through `login.conf` and … |
| `plugins/group_policy.rs` | `windows.group_policy@1`: local group policy without a domain (PLAN.md, "Windows group policy without a domain"): the agent writes the local `Registry.pol` (machine, or the one for all users) natively, bumps `gpt.ini` so Windows sees a new … |
| `plugins/helm_release.rs` | `linux.helm_release@1`: upgrades a Helm app somebody installed on this device's cluster to the approved chart and keeps its settings (docs/design/helm-and-container-updates.md, "Helm apps"). |
| `plugins/hosts_entries.rs` | `desktop.hosts_entries@1`: names the device looks up in its hosts file first (docs/design/time-synchronization-optional.md, "Time server names"; owner approved 30 Dec 2026), so that programs which ask for `time.windows.com` or … |
| `plugins/k3s.rs` | `linux.k3s@1` and `linux.k3s_app@1`: a single-node Kubernetes (k3s) on a Linux device and Helm charts on it (docs/design/container-hosts-and-build-runners.md). |
| `plugins/kiosk.rs` | `windows.kiosk@1` and `linux.kiosk@1` (PLAN.md, "User sign-in on enrolled devices and kiosk hardening": kiosk hardening and templates). |
| `plugins/mapped_drives.rs` | `windows.mapped_drives@1` (docs/design/windows-group-policy-without-a-domain.md, contract §74). |
| `plugins/mod.rs` | Setting plugins (PLAN.md, "Everything is a plugin"). |
| `plugins/msix_apps.rs` | `windows.msix_app@1`: MSIX and APPX packages and bundles, for everyone on the PC (docs/design/msix-apps.md). |
| `plugins/network.rs` | `desktop.network@1`: Wi-Fi and wired 802.1X networks in the ONC shape (PLAN.md, Plugins: Wi-Fi and wired 802.1X). |
| `plugins/password.rs` | `desktop.password@1`: local account password and lockout rules. |
| `plugins/pinned_apps.rs` | `windows.pinned_apps@1`: the apps pinned to the taskbar (policy template "Remove preinstalled apps", so removed apps don't stay pinned there). |
| `plugins/port_exceptions.rs` | `desktop.port_exceptions@1`: which ports stay open while MyDM closes the others (docs/design/listening-ports.md). |
| `plugins/registry.rs` | `windows.registry@1`: machine-wide registry values. |
| `plugins/regpol.rs` | The `Registry.pol` file format: moved to `mdm_core::regpol`, shared with the server's import of Microsoft's GPO backups. |
| `plugins/remove_apps.rs` | `windows.remove_apps@1`: removes preinstalled or unwanted apps (PLAN.md, "Apps"; policy templates "Remove preinstalled apps" and "Remove OneDrive, Office and Copilot"). |
| `plugins/runtimes.rs` | `desktop.runtime@1`: keep one shared runtime (Visual C++, .NET, ASP.NET Core, .NET Framework) installed and current (docs/design/runtime-templates.md). |
| `plugins/screen_lock.rs` | `desktop.screen_lock@1`: lock after the session is idle. |
| `plugins/security_policy.rs` | `windows.security_policy@1`: the Security Settings part of local group policy (docs/contracts/v1.md §16; PLAN.md, "Windows group policy without a domain"): account policies and local account options (`secedit`, `[System Access]`), user … |
| `plugins/serial_console.rs` | `desktop.serial_console@1`: the machine's console on a serial port (docs/contracts/v1.md §49.5, docs/design/virtual-machine-guests.md), so Proxmox VE's `qm terminal` or a console server shows the boot menu, the kernel's messages and a … |
| `plugins/server_access.rs` | `mdm.server_access@1`: keeping the device able to reach MyDM (docs/design/server-access-policy.md). |
| `plugins/services.rs` | `windows.service@1`: one Windows service per setting (contract §26.1; PLAN.md, Windows service hardening). |
| `plugins/shortcuts.rs` | `windows.shortcuts@1` (docs/design/windows-group-policy-without-a-domain.md, contract §74): shortcuts on everyone's desktop and in everyone's Start menu, written by the service into the folders for all users, where only administrators can … |
| `plugins/signin_factor.rs` | `desktop.signin_factor@1` on Linux and Windows. |
| `plugins/sysctl.rs` | `linux.sysctl@1`: kernel parameters in `/etc/sysctl.d/90-mydm-<id>.conf`, loaded at once. |
| `plugins/systemd_units.rs` | `linux.systemd_unit@1`: one systemd unit per setting (contract §52; docs/design/linux-systemd-units.md). |
| `plugins/systemd_units_tests.rs` | Tests of `systemd_units.rs` against a little fake systemd. |
| `plugins/time.rs` | `desktop.time@1`: time servers and time zone (PLAN.md, Plugins: time sync). |
| `plugins/update_source.rs` | `windows.update_source@1`: point Windows Update at the MDM's built-in WSUS endpoint (PLAN.md, "Distribution through the WSUS channel"; build plan phase 14). |
| `plugins/user_signin.rs` | `desktop.user_signin@1`: sign in with a MyDM account (PLAN.md, "User sign-in on enrolled devices and kiosk hardening"; the sign-in itself is `crate::signin`). |
| `plugins/vm_tools.rs` | `linux.vm_guest_tools@1`: the hypervisor's guest tools on a virtual machine (docs/contracts/v1.md §49.3, docs/design/virtual-machine-guests.md). |
| `plugins/web_apps.rs` | `desktop.web_app@1` (docs/contracts/v1.md §28.4; PLAN.md "Web apps as installable apps"): a web site from the catalogue installed as an app. |
| `plugins/windows_updates.rs` | `windows.updates@1`: offline update scan against Microsoft's catalog and installs of approved updates **through the Windows Update channel** (PLAN.md, "Windows updates from the WSUS catalog"; README phase 7 spikes "offline scan and … |
| `pnp_nodes.rs` | Every device Windows knows, connected or not, with the driver packages its record names (docs/design/driver-cleanup.md). |
| `ports/linux.rs` | Listening ports on Linux: who listens (`/proc`), and one nftables table, `inet mydm_ports`, that counts new incoming connections and, in `enforce`, drops the ones no exception covers. |
| `ports/mod.rs` | Listening ports (docs/design/listening-ports.md): which ports this device listens on and for which program, which of them other machines use (training), and closing the rest. |
| `ports/windows.rs` | Listening ports on Windows 10 and later, through Windows Defender Firewall. |
| `progress.rs` | How far the agent got with what it downloads and installs (docs/design/ progress-and-notifications-on-devices.md, "The step of an install"). |
| `protection.rs` | Protecting MyDM's own Windows service (contract §26.2; PLAN.md, Windows service hardening, part B). |
| `provenance.rs` | Where the apps on this device came from (inventory section `app_provenance`, docs/design/app-provenance-tracing.md). |
| `public_files.rs` | Files the agent writes for other people to read: wallpapers, the desktop's settings database, browser policies, icons. |
| `push.rs` | MQTT push (PLAN.md, "MQTT push"): a TLS connection to the broker with the device certificate, subscribed to the device's own `cmd` and `msg` topics and its groups' `notify` topics. |
| `ransomware/decoy.rs` | Decoy files of ransomware protection (docs/design/ransomware-protection.md, "Decoy files"; security path: the agent, with full rights, writes into folders people control). |
| `ransomware/isolate.rs` | Cutting a device off from the network (docs/design/ransomware-protection.md, "What happens to the program", step 5; security path). |
| `ransomware/linux.rs` | The Linux watcher of ransomware protection (docs/design/ransomware-protection.md). |
| `ransomware/mod.rs` | Ransomware protection on Windows and Linux (docs/design/ransomware-protection.md; contract §47; security path: the agent ends and blocks programs by itself). |
| `ransomware/windows.rs` | The Windows watcher of ransomware protection (docs/design/ransomware-protection.md). |
| `removal.rs` | Removal requests on the device (docs/design/removal-requests.md): a person asks, through the tray or `mydm-agent request-removal`, to take the device out of management. |
| `round_status.rs` | What the sync round does now and how the last one went, for people who press **Refresh** or **Sync now** (docs/design/progress-and-notifications-on-devices.md, "A check somebody asked for"; `agent_local@1` `round`). |
| `runtimes.rs` | Shared runtimes on this device (docs/design/runtime-templates.md): which version of the Visual C++ redistributable, .NET or .NET Framework is installed, from the registry keys Microsoft's installers keep for exactly this question, and what … |
| `schedule.rs` | Business hours and activity holds on the desktop agent (`mdm.update_schedule@1`; docs/design/business-hours-and-activity-aware-updates.md). |
| `script_exec.rs` | Starting one script run and collecting its result (docs/design/remote-commands-and-scripts.md, "Running a script on the device"): the interpreter from a fixed list, no shell in between, a clean environment, SYSTEM/root or a signed-in user, … |
| `scripts.rs` | Remote commands and scripts on Windows, Linux and FreeBSD (docs/design/remote-commands-and-scripts.md): the `run_script` command and the `mdm.script@1` setting become runs in a book kept beside the state (`scripts/book.json`); a watcher … |
| `security_tools.rs` | Security tools inventory for Windows and Linux (PLAN.md, Device inventory and change history: security tools): anti-malware, EDR, SIEM/log agents, vulnerability scanners and NAC clients from the shared catalog … |
| `selfremove.rs` | Unenroll with self-uninstall (README phase 5, Remote actions): after the unenroll command has undone every setting, cleared the state and been acknowledged, the agent removes its own package. |
| `server_trust.rs` | Following the server's root CA when it is replaced (contract §50, docs/design/root-ca-rotation.md): a verified list's roots are trusted at once, beside those held. |
| `service.rs` | Running as a system service: a systemd unit on Linux, an rc.d script run under daemon(8) on FreeBSD (docs/design/freebsd-agent.md), a Windows service (LocalSystem, automatic start, restarted on failure) on Windows. |
| `shortcut.rs` | Windows shortcuts (`.lnk`) for web apps (docs/contracts/v1.md §28.4) and `windows.shortcuts@1` (§74): the Shell's own `IShellLinkW`, with the AppUserModelID, where there is one, set through its property store so the app's window can group … |
| `signin.rs` | User sign-in with a MyDM account (PLAN.md, "User sign-in on enrolled devices and kiosk hardening"; `mdm_core::user_signin`). |
| `signin_broker.rs` | `mydm-agent enroll --signin`: enrollment for the person who signs in through the sign-in broker (contract §34; docs/design/identity-sso-and-sign-in-security.md, "Device enrollment"). |
| `signin_factors.rs` | Second factors at the OS sign-in, the device's part (contract §35; docs/design/identity-sso-and-sign-in-security.md, "Second factors at the OS sign-in", "Lost factors and recovery"). |
| `state.rs` | What the agent keeps between runs (PLAN.md, "Agent core": local state). |
| `storage.rs` | The agent's storage budget and log controls (docs/design/storage-limits-and-logging-controls.md, "Agent storage job"; setting `mdm.agent_storage@1`). |
| `store_details.rs` | How the App Store's apps are described (docs/design/app-lifecycle-and-internal-app-store.md, "Descriptions on devices"; contract §25): publisher, category, description and website, from `POST /device/v1/store/details`. |
| `store_details_tests.rs` | Tests of `store_details.rs`: when it asks, what it keeps, and what the store then shows. |
| `store_history.rs` | The App Store's history: what was installed, updated and removed here in the last year, and what didn't work (`store_history`, docs/contracts/v1.md §72, docs/design/app-lifecycle-and-internal-app-store.md, "History"). |
| `store_history_tests.rs` | Tests of `store_history.rs`: rounds as the plugins report them, and what the history says. |
| `store_launcher.rs` | "MyDM App Store" in the Start menu and the Linux app menu (docs/WINDOWS-LINUX.md "App store"). |
| `store_restart.rs` | App Store installs that need a restart (docs/design/restarts-for-app-store-installs.md): the restart itself, by the person's button or by `desktop.startup_install@1`, and finishing the install after it. |
| `store_restart_tests.rs` | Tests of `store_restart.rs` with `appstore.rs` and the applications plugin: a store install that needs a restart waits, goes on after it, and always ends. |
| `store_updates.rs` | Windows updates in the App Store (owner, 26 Dec 2026: "show windows updates in the app store"; docs/contracts/v1.md §72, docs/APP-STORE.md "Windows updates"): the updates of `windows.updates@1` that wait, are being installed or failed, and … |
| `store_updates_tests.rs` | Tests of `store_updates.rs`: Windows' history as PowerShell prints it, and what the store lists. |
| `sync.rs` | One sync round (docs/contracts/v1.md §5–7), the Rust twin of the Android `SyncEngine`: verify every envelope against the trust store, refuse downgrades and replays, keep only policies an accepted group manifest references by hash, merge, … |
| `sys.rs` | The operating system as plugins see it: files, commands and (on Windows) the registry. |
| `tray_start.rs` | The tray icon on every device with a desktop (owner, 15 Dec 2026; agent/README.md "Tray icon"). |
| `tray_watch.rs` | Brings the tray back when it stops (agent/README.md "Tray icon"): every half minute the service looks which signed-in desktops have one, and starts it again as the person, without administrator rights, through [`crate::tray_start`]. |
| `uninstall_guard.rs` | What the agent checks before it runs a program's own uninstaller as SYSTEM (docs/design/remove-installed-apps.md): only administrators may change the program, its folder, the folders above it and its uninstall entry; then it starts the … |
| `update.rs` | Signed self-update with rollback (README phase 5; docs/contracts/v1.md §14). |
| `usb_control/linux.rs` | Linux USB control watcher (contract §59.3): kernel uevents from a netlink socket (no libudev, no udev daemon needed) start a look at the devices present; a look every 30 seconds covers a socket that can't be opened or a missed event. |
| `usb_control/mod.rs` | USB control on Windows and Linux (docs/design/usb-device-control.md, "Build spec: USB control on Windows and Linux"; setting `desktop.usb_control@1`, contract §59, rules in `mdm_core::usb_control`). |
| `usb_control/sysfs.rs` | Linux USB control through sysfs (contract §59.3): devices from `/sys/bus/usb/devices`, the kernel's USB authorization (`authorized_default`, `interface_authorized_default`, per device and per interface `authorized`, the mechanism USBGuard … |
| `usb_control/winbus.rs` | Windows USB control (contract §59.3): Windows' own device installation restrictions under `HKLM\SOFTWARE\Policies\Microsoft\Windows\DeviceInstall\Restrictions`, enforced by Plug and Play also while the agent is stopped, and the read-only … |
| `usb_control/windows.rs` | Windows USB control: the native device list (Configuration Manager calls that Windows 7 already has, so the Windows 7 build keeps its imports) and the watcher, which looks every two seconds. |
| `user_messages.rs` | Messages from IT for the people at this device, shown as native notifications by the tray (contract §60, docs/design/progress-and-notifications-on-devices.md "Build spec: messages to device users in native notifications"). |
| `usersync.rs` | Settings sync relay (docs/design/user-settings-sync.md, "Where the code runs"; contract docs/contracts/v1.md §36.5): the person's own `mydm-sync` encrypts, decrypts and merges; the agent only passes its calls on to `/device/v1/user-sync/*` … |
| `virtualization.rs` | Finds out whether this device is a physical machine, a virtual machine or a container, which hypervisor runs it and which of its guest tools are there (`mdm_core::virtualization`, docs/contracts/v1.md §49.1). |
| `winaccounts.rs` | Windows local accounts through the network management API (contract §40): listing them and setting a temporary password that must be changed at the next sign-in. |
| `winsvc.rs` | Windows services through the Service Control Manager (contract §26; PLAN.md, Windows service hardening). |
| `winver.rs` | Which Windows release the agent runs on, so settings an older Windows can't carry out are reported `unsupported` instead of failing (PLAN.md "Windows 7, 8 and 8.1 agent"). |
| `work_account.rs` | Sign-in with the work account through the sign-in broker (contract §23.8, added 6 Dec 2026; docs/design/identity-sso-and-sign-in-security.md, "Windows sign-in", option B, build step 5). |
<!-- modules:end -->
