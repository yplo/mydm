# MyDM agent for Windows and Linux

`mydm-agent` is one Rust binary for Windows and Linux (README phase 5). It shares the wire contract,
signature checks and the policy merge with the server through `server/crates/mdm-core`, so a desktop
verifies and merges exactly like the server and the Android agent. The crate is a member of the
server's Cargo workspace (one lockfile), although it lives here. The same code also builds for
FreeBSD; Android has its own Java agent (`android/README.md`).

<!-- toc:begin -->
**Contents**

- [Agent variants](#agent-variants)
- [Build and test](#build-and-test)
- [Commands](#commands)
- [A sync round](#a-sync-round)
- [Offline](#offline)
- [Lab test](#lab-test)
- [Push](#push)
- [Certificates](#certificates)
- [Setting plugins](#setting-plugins)
- [Temporary admin rights (desktop.temporary_admin@1)](#temporary-admin-rights-desktoptemporary_admin1)
- [Tray icon](#tray-icon)
- [Local socket and the tray (agent_local@1)](#local-socket-and-the-tray-agent_local1)
- [Packages](#packages)
  - [Architectures](#architectures)
- [Compliance checks](#compliance-checks)
- [Not done yet](#not-done-yet)
<!-- toc:end -->

## Agent variants

Which agent file each OS gets, as the packaging scripts name them (`build-linux.sh`, `build-msi.sh`,
`build-win7.ps1`, `build-freebsd.sh`, Android's `app/build.gradle` and CI's `sign-apk.sh` step). The list
is [`schema/agents/variants.json`](../schema/agents/variants.json): file name, package key, architectures and
the systems each file is made for, with oldest and newest release. The agent index and the release notes take it
from there, and a GitHub release stops when one of its files is missing. `<v>` is
the release version (`yy.m.d`, from `MDM_AGENT_VERSION`). The package key is what agent releases, the
signed agent index and the install scripts call the file (`mdm_core::install::is_package_key`,
`flavour_of` in `mdm-keytool`); the one-liners pick it as the last column says.

| OS / release | Architectures | Agent file | Package key | How it is chosen |
| --- | --- | --- | --- | --- |
| Windows 10 1809 or later, Windows 11, Windows Server 2019 or later | x86_64 (x64), aarch64 (Arm64), i686 (x86) | `mydm-agent-<v>-windows-<arch>.msi` (agent, tray, `mydm-sync`, Ask IT and sign-in tiles, App Store where built) | `msi-<arch>` | `install.ps1`: build 17763 or later, the OS's own architecture |
| Windows 7 SP1, 8 and 8.1 (and Server 2008 R2 to 2012 R2) | x86_64, i686 (no Arm64) | `mydm-agent-<v>-windows7-<arch>.msi` (exes from `build-win7.ps1`, no App Store) | `msi-win7_<arch>` | `install.ps1`: builds 7601 to 9600 |
| Debian, Ubuntu, Linux Mint, Pop!_OS, Raspberry Pi OS | x86_64 (`amd64`), aarch64 (`arm64`), i686 (`i386`) | `mydm-agent-<v>-linux-<arch>.deb`, desktop add-on `mydm-agent-desktop-<v>-linux-<arch>.deb` | `deb-<arch>`, `deb-desktop-<arch>` | `install.sh`: `ID`/`ID_LIKE`; `dpkg --print-architecture` |
| RHEL, Rocky, AlmaLinux, CentOS Stream, Fedora, Oracle Linux, Amazon Linux | x86_64, aarch64, i686 | `mydm-agent-<v>-linux-<arch>.rpm`, desktop add-on `mydm-agent-desktop-<v>-linux-<arch>.rpm` | `rpm-<arch>`, `rpm-desktop-<arch>` | `install.sh`: `ID`/`ID_LIKE` |
| openSUSE Leap and Tumbleweed, SLES | x86_64, aarch64, i686 | the same `.rpm` files (no SUSE build of its own yet) | `suse-<arch>` if a server holds one, else `rpm-<arch>` | `install.sh` tries `suse-`, then `rpm-`, then `static-` |
| Image-based Linux (ostree/bootc: Bazzite, Bluefin, Silverblue, Kinoite, Fedora and RHEL image mode), and any other systemd distribution | x86_64, aarch64, i686 | `mydm-agent-<v>-linux-<arch>` (static musl binary, installed to `/usr/local/bin`; no desktop add-on) | `static-<arch>` | `install.sh`: `/run/ostree-booted`, or no known family |
| Yocto Project images (`yocto/meta-mydm`) | x86_64, aarch64, i686 | the same static `mydm-agent-<v>-linux-<arch>`, built into the image by the `mydm-agent` recipe (SHA-256 pinned) | `static-<arch>` | at image build time, not by the one-liner |
| FreeBSD (cross-built in CI against 14.0; lab-run on 14.3 and 14.5) | x86_64 (`amd64`), aarch64 (`arm64`), i686 (`i386`, FreeBSD 14 only: 15 dropped it; not lab-run) | `mydm-agent-<v>-freebsd-<arch>.pkg` (pkg(8) package with the rc.d service) | `pkg-<arch>` | `install.sh`: `uname -s` is FreeBSD |
| Android 8.0 (API 26) or later: fully managed, work profile on a personal phone (BYOD) or a company-owned one (COPE, Android 11+) | any ABI (no native code) | release `mydm-agent-<v>-android.apk` (`…-android-unsigned.apk` while the release has no signing key); builds `mydm-agent-offline-<debug\|release>.apk` and, for AMAPI mode, `mydm-agent-gms-<debug\|release>.apk` | uploaded under Agent releases, Android | one APK for every mode: QR or adb provisioning, or the BYOD link |

- Every Linux package and the static binary hold the same musl agent, so they run on any glibc or
  musl distribution; the packages add the systemd unit and the package manager's bookkeeping. The
  one-liner needs systemd (Alpine and other non-systemd systems are not supported by it).
- The Linux desktop add-on (tray, status window, autostart, `mydm-sync`) is added where `install.sh`
  finds a graphical desktop. The static binaries `mydm-tray-<v>-linux-<arch>` are built beside it but are
  not an install target of their own.
- Release CI ships only the `offline` APK; the `gms` flavour is built on request for AMAPI mode.
- Architectures and their Rust targets: [Architectures](#architectures). The Windows 7 build:
  PLAN.md "Windows 7, 8 and 8.1 agent". FreeBSD: `docs/FREEBSD.md`. Yocto: `yocto/README.md`.

## Build and test

```sh
cd server
cargo build -p mdm-agent --release                     # target/release/mdm-agent(.exe)
DATABASE_URL=postgres://mdm:mdm@127.0.0.1:5432/mdm cargo test -p mdm-agent
```

`tests/e2e.rs` runs the agent against the real `mdm-api` and `mdm-device` code over a socket:
enrollment (plain HTTP in the lab mode, and HTTPS pinned to the root CA with a device certificate),
signed policy sync, ETag, commands and acks, unenrollment. Plugins see the OS through the `Sys`
trait; tests use `FakeSys`, so nothing on the test machine changes.

## Commands

| Command | What it does |
| --- | --- |
| `mydm-agent enroll --server https://mdm.example --token-file <file> --ca-sha256 <hex>` | Enrolls (run by `/mdm/install.sh` and `/mdm/install.ps1`). `--token-file` reads the token from the file's first line, so it stays out of the process list and of sudo's and audit logs (`/mdm/install.sh` passes a root-only temporary file); `--token <t>` still works. Before sending the token it checks that the server chains to the pinned root CA. Generates the device key and CSR; the server returns the device certificate. `--reenroll` replaces an existing enrollment |
| `mydm-agent run` | The service: a sync round at the poll interval, exponential backoff with jitter on failure |
| `mydm-agent sync` | One round now, printing commands run and each setting's state |
| `mydm-agent compliance <profile.json> [--json]` | Audits this device against a compliance profile file (draft `compliance_profile@1`, `mdm_core::compliance`) and prints each rule's result with the value found, the score and the state; nothing changes. Exits 2 when the device is not compliant. Checks: registry values and keys (HKLM, HKU), file presence, mode, owner, group and lines, services (systemd, Windows service manager), sysctl (`/proc/sys`), packages (dpkg, rpm, Windows installed programs) |
| `mydm-agent about` / `mydm-agent notices` | Version, copyright, licence and the project link / the whole NOTICE file (built into the binary) |
| `mydm-agent status` | Enrollment, key manifest version, groups, merged policy hash, last sync and error |
| `mydm-agent admin status` / `request [--minutes N] [--reason "…"]` / `end` | Temporary admin rights for the signed-in user, through the running service's local socket (`src/admin_access.rs`; docs/contracts/v1.md §18). `mydm-agent admin list` (administrator or root) lists every request on the device |
| `mydm-agent install-service` / `uninstall-service` | Install (idempotent, also a repair) or remove the service: systemd unit `mydm-agent.service`, or the Windows service `MyDMAgent` (LocalSystem, automatic, restarted on failure, logs to `agent.log` in the state directory). Before enrollment the service waits |

State lives in `%ProgramData%\MyDM` or `/var/lib/mydm` (`--dir` or `MDM_AGENT_DIR` to change it;
`%ProgramData%\MDM` and `/var/lib/mdm` before 2 Dec 2026, moved by the service and left as links):
`state.json` (owner-only) and `device-key.pem`. `MDM_LOG` sets the log filter (default `info`).
`MDM_AGENT_ROOT` prefixes every path plugins write, for lab runs against a scratch directory.

## A sync round

1. `GET /device/v1/sync?km=<held manifest>` with the last ETag. Key manifests are checked against the
   trust roots, then group manifests (revision never goes back), then policies (kept only when a held
   group manifest names their exact hash). The merge is `mdm_core::policy::merge`.
2. Commands: verified with the command key, for this device, unexpired, run once (the seen list is
   saved before the ack). `sync`, `message` (the tray's notification, else `wall` / `msg.exe`: `user_messages.rs`, contract §60), `lock` (`loginctl lock-sessions` /
   console disconnect), `reboot` (one minute later), `unlock_account` (`params.account`: `faillock --reset` on Linux, the
   local account's lockout flag on Windows), `unenroll` (undo every setting, delete the state, then remove
   the agent's own package from a transient systemd unit (dpkg/rpm) or a one-shot SYSTEM scheduled task
   (msiexec for every "MyDM Agent" MSI registration), retrying while the package database or Windows
   Installer is busy; `params.keep_agent: true` keeps it; `params.settings: "keep"` leaves the security
   settings in place and saves their undo records for `mydm-agent restore-settings`, contract §21). Anything else is acknowledged `unsupported`.
3. Each merged setting goes to its plugin; unknown types or majors are reported `unsupported`.
   Plugins record what they changed, so a setting a later policy drops is undone. On `304 Not
   Modified` the held policy is applied again, which is the drift check.
4. `POST /device/v1/reports` with every setting's state and verification problems as events, and
   every six hours the inventory sections whose hash changed.

## Offline

When a round fails (server unreachable), the agent applies the held, already verified policy
again, so a setting changed by hand is put back while offline, and retries at least every 15
minutes. `mydm-agent sync` does the same and says so.

## Lab test

`sh server/deploy/lab-linux-test.sh mdm-ubuntu 192.168.243.130` (and `mdm-rocky .131`) starts the
VM, pastes the console's one-liner, applies a policy and checks drift correction, enforcement with
the server blocked (nftables) and unenroll, then stops the VM. Both pass (26 Nov 2026).

## Push

With a device certificate and an HTTPS server, `run` also keeps an MQTT connection to the broker
(port 8883, same pinned TLS and certificate) on the device's `cmd` and `msg` topics and its groups'
`notify` topics. A message only wakes the sync loop; the round fetches and verifies everything. On
this PC a `sync` command reached the agent and was acknowledged in about 0.4 s.

## Certificates

The device key and certificate chain live together in `state.json` (one atomic write). The agent
renews at 70 % of the certificate's lifetime with a new key. If the server stops accepting the
certificate (it expired while the device was away), the agent uses the recovery path: a new
certificate within 180 days of expiry, otherwise it only collects and runs pending unenroll and wipe
commands and reports that re-enrollment is needed.

## Setting plugins

| Setting | Windows | Linux |
| --- | --- | --- |
| `mdm.agent_config@1` | poll interval, backoff | same |
| `desktop.password@1` | local security policy via `secedit` (only differing values; originals kept for undo) | pwquality drop-in, `pwhistory.conf`, `faillock.conf`, `login.defs` in marked blocks; failed when the PAM module isn't enabled (the agent never edits the PAM stack) |
| `desktop.screen_lock@1` | `InactivityTimeoutSecs` (next restart) | GNOME system dconf database with locks; unsupported without dconf |
| `linux.sysctl@1` | - | `/etc/sysctl.d/90-mydm-<id>.conf`, `sysctl -p`, live values checked every sync |
| `windows.group_policy@1` | Native `Registry.pol` writer (`plugins/regpol.rs`) for `C:\Windows\System32\GroupPolicy\Machine` or `User`, `gpt.ini` version and extension list bumped, `gpupdate /force`; only the agent's entries change and the ones they replaced come back on undo; machine values checked live in HKLM | - |
| `windows.admin_templates@1` | Administrative Template policies by name: the server already turned each into registry values, which go into the machine or user `Registry.pol` with the same keep-and-restore code as `windows.group_policy@1` (`apply_entries`, `remove_items`); `**delvals.` for lists; the report names computer policies not in effect | - |
| `windows.security_policy@1` | Account policy and local account options (`secedit`, `[System Access]`), user rights by SID (`[Privilege Rights]`, compared as sets), advanced audit policy by subcategory GUID (`auditpol /get /category:* /r`, `/set /subcategory:{guid}`), registry security options through the `windows.registry@1` code; previous values recorded and put back | - |
| `windows.updates@1` | Windows Update Agent offline scan (`AddScanPackageService` with the cached `wsusscn2.cab`, SYSTEM only); approved missing updates installed through Windows Update itself (`CopyToCache` of the staged files, then its installer; listed in Windows Update history as "MyDM agent"); result reused until the catalog or approvals change, the PC restarts (boot time from `Sys::boot_time`) or `scan_every_hours` passes; an approved update waits `defer_days` (default 3, per update override) after its `approved_at`, counted on the PC's clock, and doesn't count as missing while it waits | - |
| `windows.driver_updates@1` | Approved drivers from the content cache (only those that fit this PC are downloaded, as `<sha256>.cab`): installed where a present device fits and runs an older driver (a lower version, and not a later date) (`mdm_core::drivers::is_update_for`), after the cabinet and every `.cat` passed `Get-AuthenticodeSignature` as Microsoft's, with `pnputil /add-driver <inf> /install` (3010 = restart needed, 259 = Windows kept the driver in use); the device's previous driver and the published `oemNN.inf` are recorded, and `uninstall` removes that package (`pnputil /delete-driver … /uninstall /force`) only while the previous one is still in `C:\Windows\INF`; sets `ExcludeWUDriversInQualityUpdate` and restores it on removal; installed drivers stay. Items with action `optional` are offered in the App store (`appstore::driver_offers`, id `driver:<update id>`, `kind: "driver"`) only where they fit, and fetched and installed only after a request marks them `requested`. Inventory section `pnp_devices` (`drivers.rs`, CIM) | - |
| `windows.remove_apps@1` | Removes Store (Appx) apps for every user and from the image (never frameworks, system-signed or non-removable packages, or a short keep list such as the Store and App Installer), desktop programs by display name through their silent uninstaller (msiexec, Office Click-to-Run with `DisplayLevel=False`, OneDrive `/uninstall`, `QuietUninstallString`; per-user installs as that user through a one-time scheduled task while they are signed in), and the `OneDriveSetup` Run entry of the default profile; one PowerShell script per sync (`-EncodedCommand`) | Only the default-profile OneDrive entry comes back; removed apps are not reinstalled |
| `windows.pinned_apps@1` | Taskbar pin list, set through Windows' own policy because no program may unpin a single taskbar item: a taskbar layout file (`%ProgramData%\MDM\layout\taskbar.xml`, `PinListPlacement="Replace"`) named by the Start Layout policy; previous values restored and the file deleted when dropped. `clear_start`: `ConfigureStartPins` written into the policy store without a real MDM enrollment was ignored on the VM, so the agent writes an empty Start layout (`assets/start2-empty.bin`, from Win11Debloat under MIT, see `assets/NOTICE-start2.txt`; its SHA-256 is checked by a unit test) into `…\StartMenuExperienceHost_cw5n1h2txyewy\LocalState\start2.bin` of every user profile once (the record lists the profiles done, so users can pin again) and of the Default profile whenever it differs, then restarts Start. Dropped: the Default profile's previous file is put back; users keep their Start |
| `windows.mapped_drives@1` | The service checks the list and passes it on in `Status::mapped_drives`; the tray (`ui/mdm-tray/src/drives.rs`) connects the drives as the person with `WNetAddConnection2W` (no name, no password, nothing remembered), keeps what it connected in `%LOCALAPPDATA%\MyDM\drives.json` and answers `drives_report`, which gives the setting's state | - |
| `windows.shortcuts@1` | `.lnk` (`IShellLinkW`) and `.url` files in `C:\Users\Public\Desktop` and the Start menu for all users; `%ProgramData%\MyDM\shortcuts.json` lists the files the agent made with their hashes, and only those are ever changed or deleted | - |
| `windows.registry@1` | HKLM values; originals restored, created values deleted | - |
| `desktop.firewall@1` | Windows Defender Firewall on every profile, default inbound action, rules in the group `MyDM <id>` (PowerShell NetSecurity); the profiles found first are restored on undo | own nftables table `inet mydm_<id>` from `/etc/mydm/firewall/<id>.nft`, loaded atomically with `nft -f`; loopback, replies and IPv6 neighbour discovery always pass; adds to ufw/firewalld, never opens what they block |
| `desktop.ca_certificates@1` | `certutil -addstore Root\|CA` (local machine); presence checked by SHA-1 thumbprint every sync; undo removes only certificates the agent added | PEM files in the anchor directory (`/usr/local/share/ca-certificates`, `/etc/pki/ca-trust/source/anchors`, `/etc/pki/trust/anchors`) and `update-ca-certificates` / `update-ca-trust extract`; unsupported on other distributions |
| `desktop.network@1` | `netsh wlan add profile … user=all` from a temporary XML (deleted at once); 802.1X and devices without the WLAN service report `unsupported` | NetworkManager keyfile (`mydm-<id>.nmconnection`, mode 600) + `nmcli connection load`, RADIUS CA in `/etc/mydm/network/`; `unsupported` without NetworkManager |
| `desktop.time@1` | NtpServer/Type via `w32tm /config` (the service is started first), `tzutil`; earlier values restored on undo | `server` lines in a marked block of `/etc/chrony.conf` or, on Debian and Ubuntu, `/etc/chrony/chrony.conf` (the `pool` lines there and in `/etc/chrony/sources.d` commented out), or a timesyncd drop-in; `timedatectl set-timezone`; earlier zone restored on undo |
| `desktop.applications@1` | MSI (`msiexec /i … /qn`, detected by product code and DisplayVersion) or silent EXE (detected by DisplayName, exactly or by prefix); `install_scope: machine` adds `ALLUSERS=1` unless the MSI properties set it; `remove_desktop_shortcuts` deletes the Public desktop `.lnk` files an install added; removal by product code | .deb (`apt-get install` of the local file, else `dpkg -i`) or .rpm (`dnf install`, else `rpm -U`), detected by package name and version; a format that doesn't fit the device is `unsupported` |
| `linux.apk_package@1` | - | One Alpine package from the content store (Alpine feeds): `apk add` of the local `<sha256>.apk` (dependencies from the device's repositories; retried with `--allow-untrusted` when the device doesn't hold the signing key, the SHA-256 being pinned by the signed policy), detected with `apk info -e -v`, removed with `apk del` when dropped (only if the agent installed it and `uninstall_on_removal` is on); devices without `apk` report `unsupported` |
| `desktop.credential_rotation@1` | Rotating password for the built-in Administrator (RID 500, any name) or a named account, set with `Set-LocalUser` (password on stdin); optional creation in Administrators | Same for `root` or a named account, set with `chpasswd` (stdin); optional creation in `sudo`/`wheel` |
| `mdm.disk_encryption@1` | BitLocker turned on (recovery key escrowed and on the drive first), TPM or TPM + PIN unlock (PIN from the user through the tray), FVE policy values restored when dropped | How each LUKS2 drive unlocks, reported (no enrolment yet) |
| `windows.bitlocker@1` | BitLocker recovery passwords of encrypted OS and fixed data volumes escrowed in the credential vault and rotated (WMI `Win32_EncryptableVolume`; new password on stdin) | - |

Firewall drift: after applying, the plugin reads the firewall back (`nft list table`, or the
profiles and the group's rules) and keeps a hash of that listing; a different listing at the next
sync applies the setting again. Block rules always win over allow rules on both systems.

The service and a `mydm-agent sync` run by hand take an exclusive lock on `state.lock` in the state
directory for a whole round, so they never overwrite each other's undo records.


**Credential vault** (`src/credentials.rs`): every round the agent reports the version and epoch each
managed account holds (`/device/v1/credentials/status`) and rotates when the server asks (rollback,
view, request, unknown version) or when it is due locally (first time, schedule, interrupted
rotation, or a password changed on the device outside the MDM: Linux compares a fingerprint of the
shadow hash, Windows `PasswordLastSet`). Escrow first: the password is made on the device, sealed to the vault key from the
verified key manifest, stored on the server, and only then set; the outcome goes to
`/credentials/applied`. The held versions are in `state.json` (`vault`), so a VM snapshot restores
an older version, which the server recognises. No vault key or no server: the password stays as it
is. Passwords reach OS tools only on standard input (`Sys::run_input`).

**BitLocker recovery keys** (`src/bitlocker.rs`, contract §15): each encrypted volume the setting
covers is the vault account `bitlocker:<volume guid>` in the same round (`credentials::Target`,
`Kind::BitLocker`). The volumes and their recovery password protector IDs come from WMI; the first
time a volume's single recovery password is read and escrowed as it is (unless
`replace_existing_key`), otherwise the agent makes a new 48-digit recovery password, escrows it,
adds it with `ProtectKeyWithNumericalPassword` (stdin), reports the new protector ID, and only then
removes the other recovery passwords (`remove_unescrowed_keys`). The held key ID is the local change
marker: when it is gone from the volume, the agent rotates. TPM, PIN and startup-key protectors are
never touched. A server without BitLocker support answers `400` and the agent leaves the keys alone.

**Security tools** (`src/security_tools.rs`, section `security_tools`): products from
`schema/inventory/security-tools.json`. Windows: Security Center (`root/SecurityCenter2`),
`Get-MpComputerStatus` and the catalog's services; Linux: systemd units, packages, `mdatp health`,
ClamAV's `daily.cld`/`daily.cvd` header. Left out of enrollment and dropped when an older server
answers 400. See what this machine reports with
`cargo test -p mdm-agent --lib live_machine -- --ignored --nocapture`.

**Container engines and Kubernetes** (`src/containers.rs`, section `containers`, read-only): Docker and
Podman here, containerd, CRI-O, LXC, LXD, Incus, systemd-nspawn and Apptainer in `containers/runtimes.rs`,
clusters in `containers/kubernetes.rs` (what is read how:
[design](../docs/design/device-inventory-and-change-history.md)). An engine that runs but doesn't answer
keeps the lists of the last report (`containers-last.json` in the state folder). Windows: the Engine API on the engine pipes that exist
(`docker_engine`, `dockerDesktopLinuxEngine`, `dockerDesktopWindowsEngine`, `podman-<machine>`, through
`Sys::named_pipes` and `Sys::local_get`, a small HTTP/1.0 client) plus Podman machine configs in every
profile and Docker Desktop's uninstall entry. Linux: the Engine API on Docker's sockets only while a
`dockerd` of that account runs (`/proc`), and `podman info|ps -a|images --format json` as root (when the
system store exists) and through `runuser` for accounts with a Podman runtime directory. Never starts or
stops anything. Left out of enrollment and dropped when an older server answers 400 (with
`security_tools`: `inventory::NEWER_SECTIONS`). See what this machine reports with
`mydm-agent inventory containers` (`mydm-agent inventory` prints every section; nothing is sent).

**Disk encryption** (`src/disk_encryption.rs`, contract §22): the plugin writes the BitLocker policy
values a TPM + PIN unlock needs (with undo) and reports the verdict of `mdm_core::disk_encryption::evaluate`.
After the vault round, `enforce` encrypts a covered drive only when the vault's recovery key is on it
(`bitlocker::targets` includes the drives `to_encrypt` names, so the key is escrowed and added first):
TPM protector, then `Encrypt` (system drive), or auto-unlock, then `Encrypt` (data drives, after the
system drive). When the policy asks for TPM + PIN and the system drive has none, the state records
`disk_pin_needed`; the tray shows **Set startup PIN…**, and `set_startup_pin` on the local socket
replaces the TPM protector with TPM + PIN (PIN on standard input; the TPM protector is put back if
that fails). On Linux the plugin reads the LUKS2 header (`cryptsetup luksDump --dump-json-metadata`)
and reports. It never encrypts a running Linux system, but on a LUKS2 root (TPM 2.0, `systemd-cryptenroll`,
dracut and `tpm2-tools`) it asks the tray for the drive's passphrase once (`disk_luks_setup`), keeps it in memory for one
round, escrows a recovery key (`luks:<uuid>`, added as a key slot by `credentials::rotate_luks`), then
enrols the TPM (+PIN), adds `tpm2-device=auto` to crypttab and rebuilds the initramfs. A later key
replacement asks for the passphrase alone (`pin: false`).

**Security inventory**: TPM, Secure Boot and disk encryption in the `security` section: BitLocker volumes
(`Get-BitLockerVolume`; the system drive counts as encrypted only when fully encrypted with protection on) or LUKS/dm-crypt
under each mounted filesystem (`lsblk -s`); `system_encrypted` is `null` when it can't be read. The console shows it as
"Disk encryption" on the device page. Key escrow comes later. `state.json` is read even with a UTF-8 byte-order mark.

**Content cache** (`src/content.rs`): before plugins run, every `desktop.*` setting with `mdm.sha256` gets
its package downloaded once from `/device/v1/content/{sha256}`, hash-checked and kept as
`<state dir>/content/<sha256>.<format>`; the plugin finds it in `mdm.local_path`. Offline rounds use the
cache too; packages no setting references are deleted. Downloads stream to `<file>.part`, hashed on
the way, and become the cache file only when the SHA-256 matches (up to 16 GB).

Shared config files are edited through `plugins/conf.rs`: the agent's lines sit in one
`# BEGIN MyDM … # END MyDM` block and lines it overrides are commented with `#mydm# `, so undo gives
the file back exactly.

## Temporary admin rights (desktop.temporary_admin@1)

`src/admin_access.rs` (PLAN.md "Temporary admin rights"; contract §18). Users ask over the local
socket (`admin_status`, `admin_request`, `admin_end`); the socket names the caller from the
connection (Unix peer uid, the pipe client's token). Auto-approve lists in the signed policy grant
at once; otherwise the request goes to the server in the next round
(`POST /device/v1/admin-access/report`, which also brings back denials) and an admin's approval
arrives as a signed `grant_admin` command (`revoke_admin` ends it early). Windows: the SID joins the
Administrators group (`S-1-5-32-544`, through ADSI by SID, `net localgroup` as fallback); Linux:
`/etc/sudoers.d/mydm-temp-<uid>` checked with `visudo -c`. The book of requests is
`admin-access.json` in the state directory; a grant is recorded before the group changes. The
service checks every 15 seconds (`admin_access::watch`) and ends grants whose time is up by its
uptime or the clock, whichever comes first, all grants when the setting leaves the policy, and all at
unenroll. Accounts that are administrators already, system and built-in accounts are refused.
Tests: unit tests in the module (FakeSys) and `tests/admin_access.rs` against the real server code;
`--ignored lab_seed_for_screenshots` with `MDM_SEED_DATABASE_URL` fills a scratch database for
console screenshots.

On demand (contract §18): `mydm-agent admin request` waits up to `--wait` seconds (60) for a
decision. `mydm-agent admin sudo -- <command>` (Linux) runs sudo at once with rights, otherwise asks,
waits, and queues the command (`admin_queue`); `take_due_commands` / `run_command` run it once as
root from the 15-second watcher after an approval naming its digest. On Windows the setting adds the
right-click entry (`ensure_verbs`, `HKLM\SOFTWARE\Classes\{exefile,Msi.Package}\shell\MyDM.RunAsAdmin`)
that starts `mydm-tray --run-as-admin`; queued Windows programs (`launch`) are opened by the user's
tray (`admin_launched`), never by the agent. `server/deploy/lab-win-admin-test.sh <ip>` runs the
Windows scenarios on a lab VM (`RESUME=1` skips setup).

Ask IT tile (`uac_tile`, contract §18, security-relevant): `ui/mdm-credprov` is the credential
provider DLL (Rust, `windows` crate COM; text in `src/text.rs`, tested on every platform). The
plugin registers it while the setting is on (`ensure_provider`, class `PROVIDER_CLSID`). The tile
calls `admin_prompt`; `local.rs` accepts that only from `System32\consent.exe` running as SYSTEM and
names the session's user. `src/elevate.rs` reads the prompt's program from AppInfo
(`prompt_program`) and starts it as the user, elevated (`start_elevated`: S4U logon, token checks,
`CreateProcessAsUserW`); `prompt_request`, `take_due_launches` and `start_launch` in
`admin_access.rs` tie it to the grant (once, hash checked, only while granted). Tests: module tests
with FakeSys (`prompt_program`, `start_elevated` are `Sys` methods), `tests/uac_tile.rs` against the
real server code; `examples/uac_spike.rs` (lab, as SYSTEM) and
`server/deploy/lab-win-uac-test.sh <ip>` on the Windows VM (the prompt driven over VNC).

## Tray icon

Every device with a desktop gets the tray by default (owner, 15 Dec 2026; `src/tray_start.rs`):

- **Windows:** the MSI always carries it and starts it at sign-in. Server Core has no desktop, so it never starts there.
- **Linux:** `install.sh` adds `mydm-agent-desktop` where it finds a display manager or a desktop session (`/usr/share/xsessions`, `/usr/share/wayland-sessions`); servers stay headless. `--desktop yes|no` overrides that, and `no` is remembered in `/var/lib/mydm/no-desktop-addon`. An agent without the tray on a machine that has a desktop adds it with its next update.
- **People already signed in** don't have to sign out: after an install or an update the service starts the tray once in every signed-in desktop without one, as that person and without administrator rights.
- **Lost icon** (`ui/mdm-tray`): on Windows the tray adds its icon again when Explorer announces a new taskbar, tries every 3 seconds until the notification area takes it, and looks every 30 seconds whether it is still there. On Linux it registers again with a panel that no longer lists it (every 15 seconds, at most three times for each panel).
- **Stopped tray** (`src/tray_watch.rs`): every 30 seconds the service looks which signed-in desktops have a tray and starts a missing one again as that person, after 1, 2, 5, 15 and 30 minutes when it keeps stopping, then no more until it has run for ten minutes. Not where the person chose **Hide until next sign-in** (mark: the volatile key `HKCU\Software\MyDM\Tray\Session`, on Linux `$XDG_RUNTIME_DIR/mydm-tray.hidden`), not where its autostart is off, and not during an agent update or removal.
- **No tray:** FreeBSD, and Linux systems on the static agent (Bazzite and other image-based systems, Alpine).

## Local socket and the tray (agent_local@1)

The tray speaks the user's language (`mdm_ui_core::i18n`, catalogs in `ui/mdm-ui-core/locales/`):
the Windows display language or the Linux locale variables by default, or the one picked in its
**Language** menu (saved per user in `%APPDATA%\MyDM\tray.json` or `~/.config/mydm/tray.json`).
`MDM_LANG=de` sets it for tests. The agent's own command line and logs stay English.

The service answers the signed-in user's apps on a local socket (`src/local.rs`, wire types in
`mdm_core::local`, client in `ui/mdm-ui-core`): `/run/mdm/agent.sock` on Linux (mode 0666 in the
root-owned 0755 directory `/run/mdm`) and the named pipe `\\.\pipe\MyDM.Agent` on Windows (local
clients only; SYSTEM, Administrators and the owner have full control, authenticated users read and
write but can't create pipe instances, so nobody can squat the name while the service runs).
One JSON object per line each way: `{"v":1,"op":"hello"|"status"|"sync_now"|"install_app","id":…}`. A request for a
major the agent doesn't serve gets `{"error":{"code":"version","versions":[1]}}` and the client
retries with the highest common one. `status` is built field by field from the state (enrollment,
server, device ID, groups, policy revision, last sync and error, each setting's state from the last
apply, online or offline, and the `mdm.agent_ui@1` options), so no credential, key, offline secret
or password ever goes out; `show_settings: off` hides the setting list. `sync_now` wakes the sync
loop like an MQTT nudge, at most once every 10 seconds; nothing on the socket changes a setting.
`status` also carries the app store (`apps`: id, name, offered and installed version, state
`available|installed|update_available|installing|failed`) unless `show_app_store` is off.

**Do nothing where the app is missing** (`desktop.app_upgrade@1`, `src/plugins/applications.rs` `AppUpgrade`): the
package fields of `desktop.applications@1` plus `detect` (Windows: names in Apps and features, prefix
or exact; Linux: the package). Installs the package only over an older installed version; leaves
devices without the app, with a newer or an unknown version alone; dropping the setting removes nothing.

**Older, newer and uninstalled apps** (`when_older`, `when_newer`, `when_uninstalled`, contract §81):
`src/plugins/applications/choice.rs` decides whether a version stays, `protect.rs` blocks uninstalling and
lifts the block when the setting goes. A setting without these fields behaves as before.

**App store** (`src/appstore.rs`, `desktop.store_app@1`): `install_app` takes the setting id of an
app the held, verified policy offers (anything else gets `not_offered`) and records it in
`app_requests.json` in the state directory (a file of its own, so the socket never writes the
agent's state during a round), then wakes the sync loop. The round marks requested offers
(`value.mdm.requested`, agent-side only) before the content cache runs, so offered packages are
downloaded only once asked for; the `StoreApps` plugin (the applications plugin with an offer flag)
installs them, reports `pending` while the package downloads, and records the installed version for
the store. A request ends after the round that tried it, whatever the result. Installed offers are
left alone (no reinstall if the user removes one); a newer offered version shows as an update.
Older agents have no plugin for the type and report it `unsupported`, which keeps them compliant;
an older agent answers `install_app` with `unsupported` and an empty store, so a newer tray just
shows no store.
`install_updates` (contract §85, docs/design/store-update-all.md) asks, as `install_app` would and
through the same checks, for every update the policy leaves to the person (`when_older: offer`, marked
`policy_update` in `store_list`, which counts them in `policy_updates`); optional apps, drivers and
firmware are left out. It answers `{"asked": n}`; `0` is no error.
`MDM_AGENT_SOCKET` moves the socket or pipe (tests, lab).

The client checks the server before trusting it: on Linux the socket's directory must be root's
and not writable by others; on Windows the pipe's server must be in session 0 (services), read with
`GetNamedPipeServerSessionId` (opening the SYSTEM process to ask, as before 0.3.1, fails for a
standard user).
`MDM_AGENT_SOCKET` on the client side skips that check (tests, lab).

`mydm-tray` (`ui/mdm-tray`) is the tray icon; its menu comes from `mdm_ui_core::menu` (one model, drawn by `win.rs` and `linux.rs`, so every desktop shows the same entries). Helpdesk details come from `mdm.helpdesk@1` (`Status.helpdesk`, only well-formed details; links open only as `mailto:` or `https://`). On Linux the item is spawned before a tray host exists and registers when one appears; `--details` while a tray runs opens only the dialog (menu entries). The tray is: a coloured disc with a mark (green check: meets
policy; amber "!": needs attention; blue dots: syncing; grey dash: not enrolled or agent stopped),
a menu with the headline, last sync, a **Settings** submenu with each setting's state, an **App
store** submenu (choosing an app asks for its install; notifications when it finishes), **Sync now**
(when `show_sync_button` allows it), **Device status…** and the IT support contact, and
notifications when a requested sync finishes or the device stops meeting policy. Windows: Win32
notification-area icon, popup menu (dark in dark mode), balloon notifications and a task dialog
for the details. Linux: StatusNotifierItem over D-Bus (`ksni`, pure Rust, no GTK, so the static
musl build works), shown by KDE Plasma, Xfce, Cinnamon, MATE, Budgie and GNOME with the
AppIndicator extension (Ubuntu ships it); notifications through `org.freedesktop.Notifications`.
It runs as the user, one per session, started by the `Run` key (MSI) or
`/etc/xdg/autostart/mydm-tray.desktop` (.deb, .rpm). `mydm-tray --print` prints the status as text;
`--show-menu` / `--details` open the menu or details once (lab screenshots). Linux screenshots without a desktop VM: `sh agent/packaging/tray-desktop.sh up <static mydm-tray>` starts an Ubuntu 24.04 Xfce desktop on Xvfb in a container with a fake agent socket (`tray-fake-agent.py`), then `click`, `move`, `key` and `shot <name>` drive it. Agent updates and
removal stop running trays before msiexec; they come back at the next sign-in.

## Packages

Built in containers, so no Windows tools are needed for packaging (output in `agent/dist/`,
git-ignored):

```sh
sh agent/packaging/build.sh linux       # static musl binaries, .deb and .rpm for x86_64, aarch64, i686
ARCHES=x86_64 sh agent/packaging/build.sh linux   # one architecture only (lab runs)
sh agent/packaging/build.sh windows     # cross-built exes and unsigned MSIs for x86_64, i686, aarch64
# Release exes: MSVC on Windows, one target per architecture (crt-static in server/.cargo/config.toml)
cd server && cargo build --release -p mdm-agent -p mdm-tray --target x86_64-pc-windows-msvc
#   ... --target i686-pc-windows-msvc, --target aarch64-pc-windows-msvc
#   (aarch64-pc-windows-msvc needs clang for ring: Visual Studio's VC/Tools/Llvm/x64/bin on PATH; GitHub's runner has it)
SIGN_P12=/src/.lab/codesign.p12 SIGN_PASS_FILE=/src/.lab/codesign.pass \
  sh agent/packaging/build.sh msi <repo-relative path to mdm-agent.exe> [x86_64|i686|aarch64]
```

### Architectures

Every desktop package comes in three architectures, named as `uname -m` and rpm name them:
`x86_64` (64-bit Intel/AMD), `aarch64` (64-bit ARM) and `i686` (32-bit x86). Package keys
(`agent_releases.flavour`, the install scripts, `agent_release@1`) are `<deb|rpm|suse|static|msi>-<arch>`,
e.g. `msi-aarch64`, `deb-i686`.

| | x86_64 | aarch64 | i686 |
| --- | --- | --- | --- |
| Rust target, Linux | `x86_64-unknown-linux-musl` | `aarch64-unknown-linux-musl` | `i686-unknown-linux-musl` |
| Rust target, Windows (release) | `x86_64-pc-windows-msvc` | `aarch64-pc-windows-msvc` | `i686-pc-windows-msvc` |
| Rust target, Windows (CI cross-build) | `x86_64-pc-windows-gnu` | `aarch64-pc-windows-gnullvm` | `i686-pc-windows-gnu` |
| .deb / .rpm architecture | `amd64` / `x86_64` | `arm64` / `aarch64` | `i386` / `i686` |
| MSI platform (summary Template) | `x64` | `Arm64` | `Intel` |

- Linux packages are cross-built from x86_64 in `rust:1-bookworm` (`build-linux.sh`): `musl-gcc` for
  the host, Debian's `gcc-aarch64-linux-gnu` / `gcc-i686-linux-gnu` as C compiler (ring) and linker
  for the others, with Rust's own musl libc. The static binary runs on any distribution.
- Windows CI exes are cross-built with MinGW-w64 (x86_64, i686) and llvm-mingw for arm64
  (`build-windows-cross.sh`; the toolchain archive is pinned by version and SHA-256 in the script).
  MinGW builds can't delay-load `pdh.dll`, so network installs (WinPE) need the MSVC-built x64
  agent. Release exes come from MSVC.
- `build-msi.sh` checks that the exes' PE machine type matches `ARCH`. wixl only knows x86 and x64:
  the arm64 MSI is laid out like the x64 one (64-bit components, `ProgramFiles64Folder`) and its
  summary Template is then set to `Arm64;1033` with `msibuild`. The i686 MSI installs into
  `C:\Program Files (x86)\MyDM` on 64-bit Windows, but `/mdm/install.ps1` never offers it there:
  it picks the MSI of the OS's architecture (`PROCESSOR_ARCHITEW6432` from a 32-bit PowerShell).
- Every architecture has the same `UpgradeCode`, so an arm64 MSI replaces an x64 one installed
  under emulation.
- `/mdm/install.sh` takes the architecture from `uname -m`, or from `dpkg --print-architecture` on
  Debian-family systems (a 32-bit userland on a 64-bit kernel installs the i386 package). The agent
  updates itself within its own flavour (`update::flavour`: Rust's `x86` is `i686`).

Linux comes in two packages (owner, 1 Dec 2026: the tray adds about 6.5 MB installed and 1.4 to 2.3 MB
to a package, so servers shouldn't carry it): `mydm-agent` (the static agent binary, headless; runs
`mydm-agent install-service` after install and `uninstall-service` on removal) and the desktop add-on
`mydm-agent-desktop` (`mydm-tray`, its XDG autostart file and the applications menu entries **MyDM** and **MyDM App Store**; depends on
`mydm-agent`; the .deb replaces older `mdm-agent` packages that still held those files). Package keys
`<deb|rpm|suse>-desktop-<arch>`. `/mdm/install.sh` adds the add-on where it finds a graphical desktop
(`graphical.target`, a display manager, or X/Wayland sessions; `--desktop yes|no` overrides), in the
same transaction as the agent. Self-update installs the add-on with the agent when it is installed or
when `/usr/bin/mydm-tray` or `/usr/bin/mdm-tray` is there (the latter from an older combined package) (`update::wants_desktop_addon`), and
skips a release that lacks it; `mdm-keytool release-sign` refuses such releases unless `--headless-only`.

`mydm-agent-gnome`, `mydm-agent-kde` and `mydm-agent-xfce` (keys `<deb|rpm>-desktop-<desktop>_<arch>`)
hold the App Store and the MyDM window as an app of that desktop. The running agent installs them from
the release it came from, apart from its own update (`src/desktop_app.rs`;
[design](../docs/design/native-linux-apps.md)).

**Names on devices** (owner, 2 Dec 2026; AGENTS.md "Names on devices"): what devices and admins see is
`mydm-…`: packages `mydm-agent` and `mydm-agent-desktop`, `/usr/bin/mydm-agent` and `mydm-tray`, the
unit `mydm-agent.service`, `mydm-agent.exe`, `mydm-tray.exe` and `mydm-credprov.dll` in
`C:\Program Files\MyDM`, release files `mydm-agent-<v>-<platform>-<arch>` with `.msi`, `.deb`, `.rpm`, `.pkg` or nothing (static)
and `mydm-agent-<v>-android.apk` ([Agent variants](#agent-variants)).
cargo crates and their build output keep their names (`-p mdm-agent`, `target/…/mdm-agent.exe`);
the packaging scripts rename the files. Installs from before the baseline release (4 Dec 2026),
which used `mdm-…` names, are reinstalled rather than upgraded.

The Windows exe embeds an application manifest (`mdm-agent.exe.manifest`) and version information,
both added by `build.rs` (winresource): `asInvoker` (the service runs as LocalSystem and the install
script and MSI run elevated, so no UAC prompt that would break scripted runs), Windows 10/11 as the
supported OS (no compatibility shims or version lie), long paths and the UTF-8 code page; product
"MyDM Agent", company "MyDM", file and product version from `MDM_AGENT_VERSION`, or the
commit's date (`ui/assets/version.rs`). Check with `(Get-Item mydm-agent.exe).VersionInfo`. MSVC builds use rc.exe from the
Windows SDK, MinGW cross-builds `<arch>-w64-mingw32-windres` (llvm-mingw's for arm64). Test executables get neither.

`packaging/systemd-test.Containerfile` is a Debian image with systemd as PID 1, for trying the
one-line install and the service without a VM (`podman run -d --systemd=always`).

## Compliance checks

`src/compliance.rs` is the agent's `Probe` for the shared compliance engine: read-only, through
`Sys` (tests on `FakeSys`). Linux file metadata comes from `stat -L -c '%a %U %G'`, services
from `systemctl show`, Windows services from `sc.exe query`/`qc` (fixed keys and numeric codes
in every language), Windows programs from the Uninstall keys through PowerShell with the name
passed as base64. Service and package names are limited to safe characters and never start
with `-`. HKCU is refused (the agent runs as SYSTEM; use HKU with a SID). Windows security policy
(`secedit /export`, once per evaluation) and audit policy (`auditpol /backup`) need the agent's
SYSTEM rights: run by hand without elevation they come back as `error`. Linux mount options come
from `/proc/mounts`, kernel modules from `/proc/modules` and `modprobe -n -v` (an `install
/bin/false` line or an error means "can't be loaded").

`src/compliance_profile.rs` is the plugin for `desktop.compliance_profile@1` (contract §20). It
tests after a change of the setting, every `check_interval_hours` and when the
`compliance_check` command sets the record's `force` flag; between tests it reports the last
result. The round passes the device ID, the policy's other setting types and the force flag in
`_`-prefixed fields (`compliance_profile::prepare`). Enforce mode applies the remediations of
failing rules (and keeps those it applied before) through the other plugins under setting id
`compliance:<id>`, skips types the policy sets itself, tests again, and undoes them when the
setting goes or switches to audit. The full report waits in the record until
`compliance_profile::upload` posts it to `/device/v1/compliance/results` (an older server's 404
is accepted). End to end in `tests/compliance.rs`.

## Not done yet

TPM-held device key, credential rotation for accounts other than local ones (domain, service
accounts),
the company portal apps (WinUI 3, GTK, Qt) on `mdm-ui-core`, the pause action over the local
socket, app store icons, descriptions and categories, OIDC enrollment. See README phase 5.

**Device images (Yocto Project)** (`src/image.rs`, section `image`): the `meta-mydm` recipe writes
`/usr/lib/mdm/built-in`. An agent that finds it never updates itself (flavour `image-<arch>`, no
release check), stays installed on unenroll (settings undone, enrollment forgotten, service stops),
and reports the section `image`: build system, machine, distro and layer revisions
(`/etc/buildinfo`), build stamp (`/etc/version`), device-tree board model, read-only root, and the
OTA updater's state (`rauc status --output-format=json`, Mender's `artifact_info`, SWUpdate's
`/etc/sw-versions`). Left out of enrollment and dropped on an older server's 400, like
`security_tools`. Installed software also comes from `opkg list-installed`. See
[`yocto/README.md`](../yocto/README.md).
