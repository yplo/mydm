# Network boot installs and recovery (PXE)

Design of one part of MyDM (moved from `PLAN.md` on 4 Dec 2026). The order in which work is done is in [`PLAN.md`](../../PLAN.md); the open work items, with checkboxes, are in [`TODO.md`](../../TODO.md).

<!-- toc:begin -->
**Contents**

- [Boot chain](#boot-chain)
  - [ProxyDHCP](#proxydhcp)
- [What the MDM menu decides](#what-the-mdm-menu-decides)
- [Boot images and profiles](#boot-images-and-profiles)
- [Answer files per OS](#answer-files-per-os)
  - [Debian](#debian)
- [Recovering a known device](#recovering-a-known-device)
- [Progress, audit and RBAC](#progress-audit-and-rbac)
- [Security](#security)
- [Server side](#server-side)
<!-- toc:end -->

A PC with no OS, a wiped disk or a broken install boots from the network and comes back as a managed device: the OS installs unattended, the agent installs and enrolls, and the device's policy brings back its settings, accounts and apps. The boot menu is netboot.xyz, either the official release preconfigured by the MDM or a customised build made on staging.

**What it covers:**

- **Known device, reinstall approved:** reinstalls the OS and recovers the device to its last known state: same device group, name, policy revision, required apps and accounts (see Replace device).
- **New hardware registered in advance** (serial, SMBIOS UUID or MAC entered or imported by CSV, with a boot profile): installs with no one at the keyboard. The CSV import (22 Dec 2026, branch `feature/boot-hardware-import`, `mdm-api/src/boot_import.rs`, `POST /api/v1/boot/hosts/import`) answers every row, first with `dry_run`, and never registers a machine that is registered already or runs an enrolled device, since registering erases it at its next network boot.
- **Unknown hardware:** boots a small menu that asks for an enrolment code, or shows a pairing code that an admin approves in the console while picking the boot profile and device group.
- **Everything else** boots from its local disk. A MAC address alone never wipes a disk.

## Boot chain

1. The firmware asks DHCP for a boot file. Either the site's DHCP gives options 66/67 (next server = the MDM, file = the netboot.xyz loader) or `mdm-netboot` answers as a **proxyDHCP** (UDP 67 and 4011): it only adds the boot file to PXE clients' offers and never hands out addresses, so it can sit beside any DHCP server ([ProxyDHCP](#proxydhcp)).
2. TFTP (answers from a new port per file, or from the listening port with `MDM_NETBOOT_TFTP_SINGLE_PORT=1`, for container hosts whose port forwarding is a relay program) sends the netboot.xyz loader that fits the firmware: `netboot.xyz.kpxe` (BIOS), `netboot.xyz.efi` (UEFI x64), `netboot.xyz-snp.efi` (UEFI with a broken NIC driver), arm64 variants later. Loaders are content-store blobs pinned by SHA-256.
3. The loader's embedded script sees that it came from a TFTP server and loads `local-vars.ipxe`, `MAC-<hex>.ipxe` and `menu.ipxe` from it, before ever trying boot.netboot.xyz. `mdm-netboot` generates these files: `local-vars.ipxe` sets `live_endpoint` to the MDM's content path and `boot_timeout`; `menu.ipxe` chains to the MDM's own menu over HTTP with the machine's facts:
   `chain http://<mdm>/boot/v1/menu.ipxe?mac=${mac:hexhyp}&uuid=${uuid}&serial=${serial:uristring}&asset=${asset:uristring}&manufacturer=${manufacturer:uristring}&product=${product:uristring}&platform=${platform}&arch=${buildarch}`
4. `mdm-device` (`/boot/v1`) matches the machine to a boot host (SMBIOS UUID first, then a meaningful serial, then MAC) and returns an iPXE script for one of the cases below.

**Two ways to run netboot.xyz:**

| | Preconfigured (default) | Customised build |
| --- | --- | --- |
| Loader | Official release binaries, unchanged, imported by hash (staging fetches them with netboot.xyz's published SHA-256 list) | Built on staging from the netboot.xyz repo with `user_overrides.yml`: `boot_domain` = the MDM, the MDM's root CA added to iPXE's trusted certificates, upstream entries off or pointed at `mdm-mirror`, `live_endpoint` = MDM content |
| Menu transport | TFTP for the first files, then plain HTTP on the LAN | HTTPS pinned to the MDM root (current + next CA, rebuilt when the root rolls) |
| Enrolment code at boot | Sent with iPXE `params` (HTTP POST) when the loader supports it; otherwise only pairing | POST over HTTPS |
| Admin sign-in at boot | Not offered (a password must never cross plain HTTP): use pairing | Local console account, password + TOTP, over HTTPS |
| netboot.xyz's own menu (live CDs, tools) | "Tools" entry, only when the site allows internet (`netboot.upstream_menu`) | Same, or local copies from the mirror |

**Secure Boot:** iPXE and wimboot are not signed for Secure Boot. Until a signed path exists, PXE installs need Secure Boot off during the install (the profile can turn it back on through firmware tools where the vendor allows). Later: a signed chain where proxyDHCP hands the distribution's signed shim and GRUB (Linux) or Microsoft's `bootmgfw.efi` with a BCD (Windows, WDS style) instead of iPXE, with the same `/boot/v1` decisions behind it.

### ProxyDHCP

Built on 25 Dec 2026 (`mdm_netboot::proxydhcp`, started by `mdm-device/src/boot.rs` `spawn_proxy_dhcp`), off unless `MDM_NETBOOT_PROXYDHCP_LISTEN` is set. **Tested with packets only, not on a network.** For sites whose router can name only one boot file, or none.

```mermaid
sequenceDiagram
  participant M as Machine (firmware)
  participant R as Router's DHCP
  participant P as MyDM proxyDHCP
  M->>R: DHCPDISCOVER (broadcast, PXEClient, option 93)
  M->>P: the same broadcast
  R-->>M: DHCPOFFER with an address
  P-->>M: DHCPOFFER without an address, with loader and TFTP server
  M->>R: DHCPREQUEST for the address (MyDM stays silent)
  R-->>M: DHCPACK
  opt UEFI firmware
    M->>P: DHCPREQUEST on port 4011
    P-->>M: DHCPACK, loader and TFTP server
  end
  M->>P: TFTP, netboot.xyz loader
  Note over M,P: The loader is iPXE and asks DHCP once more
  P-->>M: DHCPOFFER, same loader name, priority over the router's answer
  M->>P: TFTP, menu.ipxe
```

- **Who gets an answer:** only a well-formed request whose vendor class (option 60) starts with `PXEClient`. On port 67 that is a DHCPDISCOVER; a DHCPREQUEST there accepts some server's address and is answered only if it names MyDM (option 54). On port 4011 it is a DHCPREQUEST.
- **Which loader:** by option 93 (or the architecture in the vendor class of old firmware), the first of its loaders that is in `MDM_NETBOOT_DIR`: 0 BIOS, 7 and 9 x64 UEFI, 11 Arm64 UEFI. No loader means silence, so another boot server can answer. UEFI HTTP boot (vendor class `HTTPClient`) is ignored: it needs a URL and an address in one answer.
- **Next server:** `siaddr` and option 54 are the IPv4 address in `MDM_NETBOOT_URL`, which machines must reach for the menu anyway. The address a packet arrived at would be wrong behind a container's port mapping. A name is resolved once at the start.
- **BIOS and UEFI differ:** BIOS firmware gets PXE discovery control 8 (option 43), "take this file". UEFI gets no option 43, because some firmware ignores an offer that carries it; without it, UEFI asks on port 4011.
- **iPXE's own round** (user class `iPXE`) is told the loader's name again, not `menu.ipxe`. netboot.xyz's embedded script compares `${filename}` with the names it knows, and opens netboot.xyz's internet menu for any other. With a known name it loads `local-vars.ipxe` and `menu.ipxe` from the next server and never the loader, so there is no loop. The answer carries iPXE's settings priority (option 175.1), so it wins over a router that names itself as next server, and `local-vars.ipxe` answers the script's question which of the two servers to use.
- **Where answers go:** the relay (`giaddr`) if there is one, else broadcast to port 68, since the client has no address yet. On port 4011, back to the sender.
- **Hostile packets:** every length is checked and anything malformed drops the packet; an answer is never longer than its request; at most 50 answers a second. Relay information (option 82) goes back as it came.
- **Ports:** the DHCP port is opened without address reuse, so MyDM never shares it with a DHCP server on the same machine. If it can't be opened, that is logged and the device service runs on without proxyDHCP. On Linux a second socket on the boot address sends the broadcasts, so they leave by that address's interface.
- **Trust:** like every DHCP answer this is unauthenticated, and it adds nothing an attacker on the LAN couldn't already send. What gets installed is still decided by the menu.

## What the MDM menu decides

| Machine | Default (after a countdown, 10 s) | Other entries |
| --- | --- | --- |
| Known device with an armed reinstall (admin chose **Reinstall** on the device page; single use, expires in 24 h by default) | Install with the device's boot profile, then recover | Local disk, cancel |
| Registered hardware with a boot profile, no device yet | Install | Local disk |
| Known device, nothing armed | Local disk | Request reinstall (pairing, marked as a reinstall), tools |
| Unknown hardware | Local disk after 60 s | Pairing, enrolment code, admin sign-in (customised build), tools |

- **Pairing:** the menu shows a six-digit pairing number plus the machine's model, serial and MAC, and polls `/boot/v1/pair/{id}` every few seconds. The console lists waiting machines; an admin with `boot.approve` checks the number and facts, picks a boot profile (which names the device group), optionally sets the host name, and approves. The menu then continues with the install. The pairing number is not a secret: it only helps the admin pick the right row.
- **Enrolment code:** made in the console for one boot profile (default 1 hour, 1 use; up to 7 days and many uses for a rollout room), shown as `XXXX-XXXX-XX` (base32, 50 bits, rate-limited). Typed at the menu and sent in a POST body, never in a URL.
- **Admin sign-in:** customised build only; the account must hold `boot.approve`; the menu lists that admin's boot profiles.

## Boot images and profiles

- **Boot images** are vendor installation media uploaded once to the content store: Ubuntu live-server, Debian netinst/DVD, Rocky/Alma/RHEL DVD, Windows 10/11 and Server ISOs. The server indexes the ISO (ISO 9660 with Rock Ridge and Joliet; UDF for Windows media) and serves single files from it at `/boot/v1/images/{image}/{path}`, with byte ranges, so the kernel, initrd, `boot.wim` and the package tree come straight from the one ISO by hash. Admins can also upload kernel/initrd pairs for other installers.
- **Images from a folder:** an admin of the host mounts a folder of ISOs read-only and names it in `MDM_BOOT_IMAGE_DIR`. `GET /api/v1/boot/folder` lists its ISOs (`boot.view`), `POST` adds one (`boot.manage`): `mdm-api` copies it into the content store in the background, then checks it like an upload. It is a copy, never a reference, because others may write to that share and what a machine installs must stay the bytes the admin added. Symbolic links and paths that leave the folder are refused. The copy is a `boot_image_downloads` row with `source_url` `folder:<path>`; its status goes from `downloading` to `added` or `failed`, staging skips such rows, and a restart of `mdm-api` fails an unfinished one so it can be added again.
- A **boot profile** (`boot_profile@1`, JSON validated against a schema, versioned like a setting type) holds: OS family and image, device group to enroll into, locale, keyboard and time zone, disk layout (wipe the first disk; Linux LVM; encryption is left to the agent's policy so its key is escrowed), host name rule (`{serial}`, `{prefix}-{n}`, or given at pairing), local accounts, and an optional install timeout.
- **Apps and settings** are not part of the profile: they come from the device group's policy once the agent enrolls (`desktop.applications@1` and every other setting type), so a PXE install and a one-liner enrollment end in the same state.
- **Local accounts:** the profile lists accounts (name, full name, administrator or standard). No password ever goes into an answer file. The administrator account is created locked (Linux) or with no password and network logon refused for blank passwords (Windows default), and the credential vault rotation sets its password, escrowed first, right after enrollment. Standard accounts must set a password at first sign-in. A later setting type, `desktop.local_users@1`, keeps accounts in place after install (create, groups, disable, remove) under the usual undo rules; its spec needs approval.

## Answer files per OS

| OS | Boot | Answer file | Agent and enrollment |
| --- | --- | --- | --- |
| Ubuntu 22.04 / 24.04 / 26.04 | `casper/vmlinuz` + `casper/initrd` from the ISO, `url=` the ISO, `autoinstall ds=nocloud-net;s=http://<mdm>/boot/v1/s/{session}/` | Subiquity autoinstall (`user-data`, `meta-data`); progress through its `reporting` webhook to `/boot/v1/s/{session}/events` | `late-commands` copy the hash-checked `install.sh`, the agent package and a root-only token file into the target and enable a one-shot first-boot unit that runs the one-liner's install script, then deletes the token |
| Rocky / Alma / RHEL 8–10 | `images/pxeboot/vmlinuz` + `initrd.img`, `inst.repo=` the ISO tree served by the MDM, `inst.ks=…/ks.cfg` | Kickstart | `%post` writes the same first-boot unit and token file |
| Bazzite and other bootc images (Fedora Atomic, Fedora/RHEL image mode) | `images/pxeboot/vmlinuz` + `initrd.img` from Fedora's netinstall ISO, `inst.stage2=` the ISO tree (Rocky/Alma/RHEL images: `inst.repo=` as above), `inst.ks=…/ks.cfg` | Kickstart with `ostreecontainer --url=<profile's bootc_image> --transport=registry --no-signature-verification` instead of `%packages`, btrfs on Fedora; `%post` runs `bootc switch --mutate-in-place --enforce-container-sigpolicy` so later updates verify the image's signature and removes Anaconda's `multi-user.target` so the image's own default target applies (`render::kickstart_for`) | `%post` writes the first-boot unit to `/etc` (`/usr` is read-only); `install.sh` picks the static agent on `/run/ostree-booted` systems |
| Debian 13 | `install.amd/vmlinuz` + `initrd.gz` from the ISO, with the whole ISO, its loop driver, the answer file and two scripts added to the installer's root folder by the loader (see "Debian" below) | Preseed (`preseed.cfg`), without the token | `late_command` runs `debian-late.sh`: accounts, package sources, same first-boot unit and token as the others |
| Windows 10 / 11 / Server | `wimboot` with `bootmgr`, `BCD`, `boot.sdi` and `boot.wim` from the ISO; wimboot injects `winpeshl.ini` and `mdm-agent.exe` into the WinPE RAM disk | Generated `unattend.xml` (specialize and OOBE passes: computer name, locale, OOBE skipped, accounts) | `mdm-agent.exe pe-install` in WinPE partitions the disk (GPT: EFI, MSR, Windows; MBR on BIOS), downloads `install.wim`/`install.esd` by hash from the ISO over HTTP, applies the edition with DISM, runs `bcdboot`, stages the MSI, the unattend file and a token file, and writes `SetupComplete.cmd`, which installs the MSI and enrolls. No SMB share and no Windows server needed |

- The first boot enrolls with a **single-use enrollment token** made for the session: scoped to the profile's device group, expiring with the session, limited to the platform, and bound to the session's hardware (the enrolling device must report the same serial). For a recovery it also names the device it replaces (`replaces_device_id`), so the new record takes over the old one's host name and group, links to it, and the old record is retired with its certificates revoked.
- Enrollment then runs exactly like the one-liner: pinned TLS to the root hash, device-made key, certificate, policy sync. The install is finished when the first compliance report comes in.

### Debian

Debian's ISOs carry no network-boot files: the installer in `install.amd/` looks for a CD drive and can't read packages over HTTP from the ISO's tree, and the netboot variant would need a signed mirror (22 Dec 2026, read from the Debian 13.8 netinst image). So `mdm_netboot::debian` does it this way:

- **Boot:** the iPXE script loads kernel and initrd and adds files to the installer's root folder (iPXE's `initrd <address> <path>`): `/preseed.cfg`, `/mydm-early.sh`, `/mydm-late.sh`, the ISO's own `loop-modules` package (`debian::loop_udeb` finds it) and the ISO as `/mydm.iso`. On UEFI the kernel gets them all as `initrd=initrd.magic`. An ISO without the loop driver is refused at the menu.
- **`debian-early.sh start`** (`preseed/early_command`) loads the driver and mounts the ISO on `/cdrom`. The installer takes a mounted `/cdrom` as it is, but then leaves out queueing `apt-cdrom-setup` and `apt-mirror-setup`, so the script does; and `cdrom-detect/hybrid` is set, or `apt-cdrom-setup` would unmount the ISO and look for a drive.
- **`debian-early.sh disk`** (`partman/early_command`) runs with the network up: it claims the session for the installer's address, picks the first fixed disk and reports the start.
- **No questions:** root is locked with `*`, because the installer asks for a password when it reads `!`; the mirror and update services stay off, because both ask when they can't be reached.
- **The token** is only in `debian-late.sh`. The installer copies its answers to `/var/log/installer`, so the answer file never holds it.
- **curl** is not on the netinst ISO: the first boot stands in for it with `wget`.
- **Cost:** the ISO sits in memory twice while the kernel unpacks it, so a machine needs 4 GB for the 800 MB netinst image.

## Recovering a known device

"Last known state" is what the MDM holds for the device, not a disk image:

- **Restored:** device group and therefore the policy revision, host name, required apps (reinstalled by the agent from the content store), local accounts from the profile and from `desktop.local_users@1`, Wi-Fi and 802.1X profiles, certificates (newly issued), BitLocker or LUKS enabled again by policy with a new escrowed key. Optionally the available apps the old install had (from its inventory history), as in Replace device.
- **New:** keys, device certificate, offline unlock secret and the rotated admin password; the old record's vault history and recovery keys stay viewable for at least 90 days for the old disk.
- **Not restored:** user files and app data, which belong to file sync (phase 12) or the site's backup tool. The console says so before an admin arms a reinstall.
- **Timeline:** the device's history shows "reinstalled over the network" with who approved it, the boot profile and image hash.
- First step: a reinstall creates a new device record linked to the old one (the re-enrollment path already retires the old record by serial). Once Replace device keeps one record across hardware changes, reinstall uses the same mechanism and the record stays the same.

## Progress, audit and RBAC

- **Sessions:** each install is a `boot_sessions` row: host, profile, image, kind (`install` or `recover`), state (`menu`, `approved`, `installing`, `first_boot`, `enrolled`, `compliant`, `failed`, `expired`, `cancelled`) and an insert-only event list from the installers. The console shows waiting machines, running installs and failures with the installer's last message.
- **Permissions:** `boot.read` (Read-only, Auditor), `boot.manage` for images, profiles, registered hardware and enrolment codes (Owner, Admin), `boot.approve` for pairing approvals and reinstalls, which wipe disks (Owner, Admin, Helpdesk). Optional second-admin approval for reinstalls of devices in chosen groups.
- **Audit:** `boot.profile.*`, `boot.host.*`, `boot.pairing.approved`, `boot.reinstall.armed`, `boot.session.started|finished|failed`, `boot.code.created|used`; webhook events `boot.session.*`.

## Security

- PXE, TFTP and the first HTTP steps are unauthenticated and can be watched or spoofed on the LAN. So everything served at boot is either public installation media and loaders (checked by hash where the client can) or tied to a session that an admin decision created.
- **No disk is wiped without an admin decision:** an armed reinstall, registered hardware, a pairing approval or a valid enrolment code. A known device's default is always its local disk.
- **Session URLs** carry a 128-bit session ID, accepted only from the client address that booted, only while the session is open (4 h by default), and only a few times. They carry no enrollment token: the answer file holds a separate single-use token, bound to the session's hardware and group, that the agent sends only over TLS pinned to the root hash. Someone on the LAN who reads the answer file can at most race to enroll one machine into that group while the session is open, and the console shows the hardware that used it. Sites that need more use the customised build (HTTPS from the first menu on) or register hardware in advance.
- **No passwords in answer files**; enrolment codes and admin sign-ins travel only in POST bodies, and admin sign-ins only over HTTPS.
- **Rate limits** on pairing and code attempts per client address; codes lock after 5 wrong tries per boot.
- Boot traffic is read-only for the TFTP server; `mdm-netboot` binds UDP 67/69/4011 with `CAP_NET_BIND_SERVICE` only and never writes to the database except through `mdm-device`.

## Server side

- **`mdm-netboot`** (new service in the `mdm` image, server and edge roles): TFTP (RFC 1350 with blksize, tsize and windowsize options) for loaders and the generated iPXE files, optional proxyDHCP. Edge caches run it per site, with boot images from their content cache. Interim: the listeners run inside `mdm-device` when `MDM_NETBOOT_TFTP_LISTEN` and `MDM_NETBOOT_PROXYDHCP_LISTEN` are set.
- **`/boot/v1`** on `mdm-device` (device-facing, versioned like `/device/v1`): `menu.ipxe`, `pair`, `code`, `signin`, `s/{session}/…` (answer files, events, `boot.ipxe`), `images/{image}/{path}`.
- **`/api/v1/boot`** on `mdm-api`: `images`, `profiles`, `hosts` (registered and seen hardware, CSV import; `POST hosts/assign` gives known machines or devices a boot profile: without an enrolled device the machine is registered and installs at its next boot, an enrolled device, linked or recognised by serial, only gets it as its reinstall profile and is never registered, so retiring it starts nothing), `pairings` (list, approve, reject), `codes`, `sessions`, and `POST /api/v1/devices/{id}/reinstall` (arm, with profile and expiry) / `DELETE` (disarm).
- **Tenancy:** boot requests carry no credential, so each `mdm-netboot` listener and `/boot/v1` address belongs to one tenant (`MDM_NETBOOT_TENANT`, default the only tenant). Providers with several tenants on one network give each its own boot address or VLAN.
- **Tables:** `boot_images`, `boot_profiles` (+ immutable versions), `boot_hosts`, `boot_pairings`, `boot_codes`, `boot_sessions`, `boot_session_events`; `enrollment_tokens` gains `boot_session_id`, `bound_serial` and `replaces_device_id`.
- **Compatibility:** all of this is additive. Agents of every supported version enroll with the token the session makes, because the token check happens on the server; nothing changes for devices that never network-boot, and compliance of older agents is untouched.
- **Offline:** loaders, images and answer files all come from the MDM; nothing at boot needs the internet unless the site turns on netboot.xyz's upstream menu.
- **Keys:** no new key type. Session IDs and enrolment codes are stored hashed (`s1$`). The customised build pins the MDM's root CA set, so a root rollover rebuilds the loader with current + next before the switch (phase 9 rotation drill).


**Processor architectures** (owner, 2 Dec 2026; branch `feature/netboot-arch`): a boot image records its architecture (`boot_images.arch`: `x86_64`, `aarch64`, `i686`; read from the ISO's `EFI/BOOT` loaders, x64 winning over a bundled 32-bit loader, or Debian's `install.amd|386|a64` path; admins can set or correct it). Machines report theirs at the menu: `${buildarch}` on UEFI, and on BIOS a `cpuid --ext 29` check because BIOS always runs the 32-bit loader. An image fits a machine of its own architecture, and a 32-bit image also fits a 64-bit BIOS machine; unknown on either side fits (images from before, hardware registered in advance). The console offers only fitting profiles when approving a pairing or arming a reinstall, and the API refuses the rest there and on host updates; the boot menu explains a mismatch instead of installing. Windows PE gets the agent from `msi-<arch>` and the answer file's `processorArchitecture` follows the image; Windows on Arm64 is refused until a wimboot for Arm64 is available. DHCP picks the loader by option 93 (BIOS `netboot.xyz.kpxe`, x64 UEFI `netboot.xyz.efi`, Arm64 UEFI `netboot.xyz-arm64.efi`; 32-bit UEFI has no netboot.xyz loader).
