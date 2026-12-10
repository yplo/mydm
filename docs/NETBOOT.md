# Installing and recovering PCs from the network

**Status: on `main`, tested on VMware VMs (1 Dec 2026).** An empty Ubuntu 24.04 VM paired from the
console and installed unattended; the same VM was then reinstalled from its device page and came
back under the same name, in the same group and compliant; an empty Windows 11 25H2 VM installed
through WinPE with an enrolment code and enrolled compliant. Rocky, Alma and RHEL install through kickstart in the same way.
Bazzite and other bootc images install from Fedora's netinstall ISO (tested on a VMware VM, 5 Dec 2026).

MyDM installs Windows and Linux on machines that start from the network (PXE). The machine loads
the official [netboot.xyz](https://netboot.xyz) loader from the MDM's TFTP server, and netboot.xyz
reads its menu from the MDM. The MDM decides what each machine gets:

| The machine is… | What it sees |
| --- | --- |
| **New** (hardware the MDM doesn't know) | A menu: boot the local disk (default), get a **pairing number** for an admin to approve, or type an **enrolment code** |
| **Registered hardware** (added on the Network boot page with a profile) | The install starts on its own |
| **A known device** | Its own disk, as if nothing happened, unless an admin chose **Reinstall** on its device page |
| **A known device armed for reinstall** | A 10-second warning, then the reinstall |

After the install, the agent enrolls with a one-time token bound to that machine's serial number.
The device joins the profile's group, and the group's policies install its apps, set its accounts
and escrow the admin password in the credential vault. **No password is ever written into the
installer's answer files.** User files are not restored.

<!-- toc:begin -->
**Contents**

- [What you need](#what-you-need)
- [The Network boot page](#the-network-boot-page)
- [A new machine: pairing from the console](#a-new-machine-pairing-from-the-console)
- [A new machine: enrolment code](#a-new-machine-enrolment-code)
- [Windows](#windows)
  - [Windows 7, 8 and 8.1](#windows-7-8-and-81)
- [Bazzite and other bootc images](#bazzite-and-other-bootc-images)
- [Recovering a known device](#recovering-a-known-device)
- [Machines without a boot profile](#machines-without-a-boot-profile)
- [Processor architectures](#processor-architectures)
- [Troubleshooting](#troubleshooting)
<!-- toc:end -->

## What you need

- MyDM's device service reachable over plain HTTP on the network the machines boot from
  (`MDM_NETBOOT_URL`), and its TFTP listener (`MDM_NETBOOT_TFTP_LISTEN`, UDP 69) with the netboot.xyz
  loaders in `MDM_NETBOOT_DIR` (see [`server/README.md`](../server/README.md)).
- Your DHCP server pointing PXE clients at the MDM: *next-server* = the MDM's address, and a
  *filename* that matches the machine's firmware, picked by the client architecture it sends
  (DHCP option 93):

  | Option 93 | Firmware | Loader (filename) |
  | --- | --- | --- |
  | 0 | BIOS (32- and 64-bit PCs) | `netboot.xyz.kpxe` |
  | 7 or 9 | x64 UEFI | `netboot.xyz.efi` |
  | 11 | Arm64 UEFI | `netboot.xyz-arm64.efi` |
  | 6 | 32-bit UEFI | none: netboot.xyz has no loader for it, so such machines can't boot from the network |

  Put every loader your machines need in `MDM_NETBOOT_DIR`. A DHCP server that can't choose by
  option 93 can only serve one kind of machine.
- Machines set to try the network before their disk, or started once from the firmware's boot menu
  (**EFI Network**).
- For IPv6: set `MDM_NETBOOT_URL6` to the service's IPv6 address and listen for TFTP on both
  families (`MDM_NETBOOT_TFTP_LISTEN=0.0.0.0:69,[::]:69`); machines that boot over IPv6 then get IPv6
  addresses in every script. The firmware itself must boot over IPv6 (DHCPv6 boot file URL, or UEFI
  HTTP boot), and Ubuntu's installer needs IPv4 (dual-stack networks are fine); Windows PE,
  Rocky/Alma/RHEL and Fedora (Bazzite) install over IPv6 too.
- On the console's **Network boot** page: a **boot image** (upload the vendor ISO: Ubuntu Server
  live, Windows 10/11, Rocky/Alma/RHEL DVD, Fedora netinstall for Bazzite and other
  [bootc images](#bazzite-and-other-bootc-images)) and a **boot profile** (image, device group, host name
  rule, time zone, locale, keyboard, local accounts). Use the ISO for the machines' processor: see
  [Processor architectures](#processor-architectures). Viewing the page needs `boot.view`; profiles and
  images need `boot.manage`; approving machines and arming reinstalls need `boot.approve`.

## The Network boot page

**Devices → Network boot** has five pages:

- **Machines**: machines waiting at the boot menu for an approval (the navigation shows how many),
  [machines without a boot profile](#machines-without-a-boot-profile), and the installs with each step
  the installer reported.
- **Boot profiles**: one card per profile with its OS, boot image, device group, host name rule and
  accounts. **New boot profile** opens the editor: what to install (pick a boot image), where it goes
  (device group, host name rule), install settings and the local accounts, one row each.
- **Enrollment codes**: create a code for a boot profile (how many machines, how long it stays
  valid), copy or print it, and see how often each code was used.
- **Boot images**: the uploaded ISOs.
- **Hardware**: every machine that booted from the network, with its IP configuration, its device and
  its boot profile, which you can assign here, and registering hardware in advance.

A boot profile decides the OS (through its boot image) and the device group. It isn't a policy: the
group's policies, which can mix Windows, Linux and Android settings, reach the device after it
enrolls, and each device applies only its own platform's settings.

![Boot profiles](images/console-netboot-profiles.png)

What the boot menu does with a machine (`mdm-device/src/boot.rs`, `menu`):

```mermaid
flowchart TB
  B["Machine boots from the network"] --> R{"Reinstall armed<br/>for this device?"}
  R -->|"yes, single use"| I["10-second warning,<br/>then install"]
  R -->|"no"| H{"Registered hardware<br/>with a profile and<br/>no device yet?"}
  H -->|"yes"| I
  H -->|"install already in<br/>its first boot"| D["Boot the local disk"]
  H -->|"no"| K{"Known device?"}
  K -->|"yes"| D
  K -->|"no"| N["Menu: local disk (default),<br/>pairing number or enrolment code"]
  N -->|"pairing approved<br/>or code accepted"| I
```

## A new machine: pairing from the console

1. Start the machine from the network. The MyDM menu names the machine and shows its IPv4 and IPv6
   addresses. Pick a choice with the arrow keys and Enter, or press its number. **1. Boot from the
   local disk** is the default, so a machine nobody is in front of never gets erased.

   ![MyDM boot menu on a new machine](images/netboot-menu-new.png)

   **Show network details** lists the interface's MAC; the IPv4 address and mask, whether it came
   from DHCP or was set statically, the IPv4 gateway and IPv4 DNS server; the IPv6 address and
   prefix with how it was configured (DHCPv6, SLAAC, link-local or static), IPv6 gateway and IPv6 DNS server; the domain and the MDM address the machine uses. The
   console's machine cards and Hardware page show the same details.

   ![Network details at the boot menu](images/netboot-menu-network.png)

2. Choose **Install: get a pairing number for an admin to approve**. The machine shows a six-digit
   number and waits (Ctrl-C boots its own disk).

   ![Pairing number on the machine's screen](images/netboot-pairing.png)

3. In the console, open **Network boot**. The machine is listed under **Waiting machines** with its
   model, serial number, MAC and network details. Type the six digits from its screen (this proves
   you are approving the machine in front of you), pick the boot profile (each tile shows its OS and
   group), optionally a host name, and choose **Approve and install**.

   ![Waiting machines in the console](images/console-netboot-waiting.png)

   The Hardware page lists every machine that booted from the network with the same details.

   ![Hardware with each machine's IPv4 and IPv6 configuration](images/console-netboot-hardware.png)

4. The machine shows what it will install (boot profile, OS, host name) and a 10-second warning
   before the disk is erased; any key cancels and boots the disk.

   ![Before the install starts](images/netboot-install-start.png)

   Then the machine continues by itself. Ubuntu fetches the installer and the ISO from the MDM and
   installs unattended; **Installs** shows each step as the installer reports it.

   ![Ubuntu fetching the ISO from the MDM](images/netboot-ubuntu-download.png)
   ![Ubuntu's unattended installer](images/netboot-ubuntu-installer.png)
   ![Installs: installing](images/console-netboot-installing.png)

5. The machine reboots into the new system and the agent enrolls. The install moves to
   **Enrolled**, then **Compliant** once the first compliance report arrives.

   ![First boot with the MyDM agent](images/linux-ubuntu-netboot-firstboot.png)

6. The device page shows the new device in its group, with the profile's apps installed and the
   admin account's password already rotated and escrowed.

   ![The new device in the console](images/console-netboot-device-enrolled.png)

A pairing and the install session it starts (`boot_pairings.status`, `boot_sessions.status`):

```mermaid
stateDiagram-v2
  state "Pairing" as P {
    direction LR
    [*] --> waiting: machine shows six digits
    waiting --> approved: admin types the digits, picks a profile
    waiting --> rejected: admin rejects it
    waiting --> expired: not approved in time, or the machine asks again
    approved --> used: machine continues to the install
  }
  state "Install session" as S {
    [*] --> s_approved: pairing, code, registered hardware or reinstall
    s_approved --> installing: answer file fetched, or Windows PE started
    installing --> first_boot: installer finished
    s_approved --> first_boot
    first_boot --> enrolled: agent enrolls with the session's token
    enrolled --> compliant: first compliant report
    s_approved --> failed: installer reports a failure
    installing --> failed
    s_approved --> expired: not finished in time
    installing --> expired
    s_approved --> cancelled: admin cancels, or the machine boots again
    installing --> cancelled
  }
```

## A new machine: enrolment code

For a batch of machines, or when no admin is at the console, create a code on the **Enrollment
codes** page: pick the boot profile, how many machines it may install and how long it stays valid (up
to 7 days). The code is shown once, large, with **Copy** and **Print card** (a card with the code and
the three steps for the person at the machine). The code decides what is installed: its boot
profile's OS and group. At the boot menu choose **Install: enter an enrolment code** and type it;
dashes are optional. The machine shows the boot profile and OS it will install, and the install
starts after the 10-second warning. Revoke the code when the batch is done.

![Creating an enrolment code](images/console-netboot-codes.png)
![Typing the code at the machine](images/netboot-code-entry.png)

![Typing an enrolment code; Windows PE starts](images/netboot-windows-11-code.png)

## Windows

Windows installs through Windows PE from the same ISO: the MDM serves `boot.wim` through wimboot,
and the agent's `pe-install` mode wipes the disk (UEFI/GPT), applies `install.wim` from the MDM,
writes an answer file with the profile's accounts, time zone and language, and makes the agent
install and enroll at first start. Windows setup's own screens are skipped.

![The MyDM network install in Windows PE](images/netboot-windows-11-pe.png)

![Applying the Windows image](images/netboot-windows-11-apply.png)

The machine restarts into Windows, which finishes setup on its own and starts the agent. The
agent enrolls the device and the install moves to **Compliant**. The profile's accounts are there;
any account other than the administrator chooses its password at its first sign-in.

![Windows starting after the image was applied](images/windows-11-netboot-firstboot.png)
![A profile account signing in for the first time](images/windows-11-netboot-signin.png)
![The Windows device in the console](images/console-netboot-device-enrolled-windows.png)

### Windows 7, 8 and 8.1

These install the same way. The server reads the Windows version from the ISO when you add the
boot image (or takes the version you type). Windows PE then gets the Windows 7 agent build, so
upload `mydm-agent-<version>-win7-<arch>.msi` under **Apps, Agent releases** first.

Older Windows can't run the agent until a few updates are in. Upload these to the content store
and list them in the boot profile's `windows_prereqs` setting as `{name, sha256}` pairs (API or
`mdmctl`; not yet a console field):

- `windows6.1-kb4490628-x64.msu` (servicing stack) and `windows6.1-kb4474419-v3-x64.msu` (SHA-2 code signing),
- `ndp48-x86-x64-allos-enu.exe` (.NET Framework 4.8, offline installer),
- `Win7AndW2K8R2-KB3191566-x64.msu` (WMF 5.1, from its zip).

For Windows 8.1 list `Windows8.1-KB2919442-x64.msu` and `Windows8.1-KB2919355-x64.msu` (the
servicing stack and Windows 8.1 Update) and `Win8.1AndW2K12R2-KB3191564-x64.msu` (WMF 5.1).

At first start Windows installs them, restarting twice, and only then installs the agent and
enrolls. This takes 20 to 40 minutes longer than a Windows 10 or 11 install. Set
`windows_edition` to the image's edition name (for example `Windows 7 ULTIMATE` or `Windows 8.1
Pro`; the default is `Windows 7 PROFESSIONAL`). Windows 8 and 8.1 need a product key to install
unattended: put yours in `windows_product_key`, or Microsoft's generic setup key for the edition,
which installs without activating.

What is different from a Windows 10 or 11 install:

- Windows 7 installs on BIOS (legacy) machines only: a UEFI machine is refused at the boot menu.
- Windows PE 3.0 of these versions crashes on several processors, so MyDM starts it on one; the
  installed Windows starts on all of them (the first boot removes the setting).
- The first boot also turns off Internet Explorer's first-run setup and Windows' question about the
  network location, and on Windows 7 rates the graphics (`winsat`) so the Aero look turns on once
  a suitable display driver is there. The agent repeats the rating when a new display driver
  arrives later.
- The **Sign in with your work account** tile and the App Store work as on Windows 10 and 11; the
  store is a native window with the Aero look on Windows 7 and the flat Windows 8 look on 8 and 8.1.

| | |
| --- | --- |
| <img src="images/netboot-windows-7-countdown.png" alt="The MyDM network install countdown for Windows 7" width="380"> | <img src="images/netboot-windows-7-pe.png" alt="Windows PE applying Windows 7 through WIMGAPI" width="380"> |
| <img src="images/windows-7-netboot-firstboot.png" alt="Windows 7 installing its updates at first start" width="380"> | <img src="images/windows-7-netboot-signin.png" alt="Windows 7 sign-in screen with the work account tile" width="380"> |
| <img src="images/windows-8-1-netboot-signin.png" alt="Windows 8.1 sign-in screen with the work account tile" width="380"> | |

## Bazzite and other bootc images

**Status: tested on a VMware VM (5 Dec 2026).** An empty UEFI VM registered by its MAC address
booted the Fedora 45 netinstall ISO from the MDM, installed `ghcr.io/ublue-os/bazzite:stable`
(Bazzite 45) on btrfs in about 35 minutes, and at first boot enrolled compliant with the static
agent; the admin account's password was rotated and escrowed, and the system updates from the
signed image (`ostree-image-signed:`).

[Bazzite](https://bazzite.gg) and the other image-based Linux systems built with bootc (Fedora
Atomic: Bluefin, Aurora, Silverblue, Kinoite; Fedora and RHEL image mode) are not installed from
packages: the installer copies one container image onto the disk, and later updates replace that
image as a whole. MyDM installs them with Fedora's own installer, Anaconda, which it starts from
**Fedora's netinstall ISO**, and an answer file (kickstart) that names the container image.

What you set up:

1. **A boot image**: upload the *Fedora Everything* (or Fedora Server) **netinstall** ISO for the
   machines' processor, and pick **Fedora netinstall (Bazzite and other bootc images)**. Use the
   Fedora release the image is built on, or a newer one: Bazzite 45 (Fedora 45) needs the Fedora 45
   or later netinstall ISO. The ISO only carries the installer (about 1 GB); nothing else is copied
   from it.
2. **A boot profile** on that image: under **Container image**, choose a Bazzite edition (KDE,
   GNOME, NVIDIA, Deck for handhelds and living-room PCs) or **Other container image** and type its
   reference, such as `ghcr.io/ublue-os/bluefin:stable` or `quay.io/fedora/fedora-bootc:45`. The
   rest of the profile (group, host name rule, time zone, locale, keyboard, accounts, SSH server)
   works as for Rocky. A Rocky/Alma/RHEL profile can also name an image, for RHEL image mode.
   Through the API or `mydmctl` the field is `bootc_image` in the profile's settings.

The machines download the image from its registry during the install (Bazzite: about 8 GB from
`ghcr.io`), so they need internet access or a registry mirror you name in the reference; the MDM
serves only the installer. Then:

- The disk is erased and laid out on btrfs, Bazzite's own layout (Rocky-based images follow the
  profile's disk layout instead).
- The installer pulls the image without checking its signature, because Anaconda has neither the
  image's signature policy nor its keys. Before the first boot the install points the system at the
  image's own policy (`bootc switch --enforce-container-sigpolicy`), so every later update is
  checked against the image's signing key. Universal Blue's own ISOs install the same way.
- Anaconda would leave the machine at a text login (it sets `multi-user.target` when it installs
  in text mode); the install removes that setting, so the image's own default applies: Bazzite
  starts its graphical login.
- The profile's accounts are made as for Rocky: the admin account in `wheel` and locked until the
  vault sets its password, the others choose their password at first sign-in.
- At first boot the agent installs and enrolls with the install's one-time token, as on other
  Linux. On image-based systems the install script picks the **static agent** (into
  `/usr/local/bin`, its service in `/etc/systemd/system`), because `/usr` is read-only there and
  `dnf` can't install packages; upload the `static-<arch>` agent under **Apps, Agent releases**. The
  agent updates itself in place like any static install. The tray and the App Store window are not
  part of the static agent yet, and apps of type `.rpm` don't install on these systems: use
  Flatpak apps, which Bazzite brings.
- OS updates stay with the image: Bazzite updates itself (`bootc upgrade` or `ujust update`) from the
  same image reference.

How a Bazzite install goes, from the boot menu to the enrolled device (`mdm-device`'s `start`, then
`ks_cfg` with `render::kickstart_for`, and the first boot script; the session moves through the
statuses shown under [pairing](#a-new-machine-pairing-from-the-console)):

```mermaid
sequenceDiagram
  participant M as Machine
  participant D as mdm-device
  participant R as Image registry
  M->>D: boot menu, profile approved
  D-->>M: Anaconda from the Fedora netinstall ISO
  M->>D: GET ks.cfg
  Note over D: new one-time enrollment token
  D-->>M: kickstart with the container image
  M->>R: pull the image, no signature check yet
  Note over M: btrfs, image deployed, accounts made
  Note over M: origin set to the image signature policy
  M->>D: installed event, reboot
  M->>D: first boot runs the install script
  D-->>M: static agent, hash-checked
  M->>D: enroll with the token
  Note over M: first boot script deletes itself
  M->>R: later updates, signature checked
```

![Anaconda deploying Bazzite from the registry](images/netboot-bazzite-deploy.png)
![The installed Bazzite at its login screen](images/linux-bazzite-netboot-login.png)

A profile on a Fedora netinstall image must name a container image: the console asks for one, the
API refuses the profile without it, and a profile changed by hand to have none shows *this boot
profile has no container image to install* at the machine instead of starting.

## Recovering a known device

A known device boots its own disk unless you arm a reinstall:

1. On the device page, under **Reinstall from the network**, pick a boot profile (or keep the one it
   was installed with) and choose **Reinstall at next network boot**. Only boot profiles of the
   device's own OS family are offered: the device keeps its record, so a reinstall can't turn a
   Linux PC into a Windows one (enroll it as a new machine for that). The reinstall stays armed for
   24 hours, and **Cancel reinstall** disarms it.

   ![Reinstall armed on the device page](images/console-netboot-reinstall-armed.png)

2. Start the device from the network, for example from the firmware's boot menu.

   ![EFI Network in the firmware boot menu](images/netboot-efi-network.png)

3. The machine shows a 10-second warning (any key cancels and boots the disk), then erases the disk
   and installs.

   ![Reinstall warning](images/netboot-reinstall-boot.png)

4. The agent enrolls as the **same device**: same name, same group, same policies, apps and
   accounts. The old record is retired (its certificates are revoked), so the device list shows it
   once.

   ![Installs after the reinstall](images/netboot-installs-recovered.png)
   ![The device back in the device list](images/console-netboot-device-back.png)

## Machines without a boot profile

A machine that reached the boot menu but was never paired, and a PC that enrolled with a one-line
command instead of a network install, have no boot profile. Assign one without registering the
hardware again:

1. Open **Network boot → Machines** (the list **Machines without a boot profile**) or **Network boot →
   Hardware** (every machine). Choose **Assign boot profile** on a machine, or tick several and choose
   **Assign a boot profile to … selected machines**.
2. Pick the profile. Only profiles that fit every chosen machine are offered.

   ![Assigning a boot profile to two machines on the Hardware page](images/console-netboot-assign.png)

What happens next depends on the machine (`mdm-api/src/boot.rs`, `assign_one`):

```mermaid
flowchart TB
  A["Assign boot profile"] --> D{"Enrolled device?<br/>linked, or same<br/>serial number"}
  D -->|"no"| I["Next network boot erases<br/>the disk and installs"]
  D -->|"yes"| K["Keeps running and<br/>boots its own disk"]
  K --> R["Reinstall on the device page<br/>uses the assigned profile"]
```

- **No enrolled device:** the console asks first, because the next network boot erases the disk and
  installs the profile with nobody at the keyboard. **Change → Remove the profile** takes it back
  until then.
- **Enrolled device:** nothing is installed. MyDM recognises a PC that enrolled by itself by its
  serial number and shows its name. The profile must be for the device's own OS family, and it is
  preselected when you [reinstall the device](#recovering-a-known-device). Retiring the device
  later doesn't start an install.

The device page does the same under **Reinstall from the network** with **Assign without
reinstalling**, also for a device that never booted from the network. A PC without a usable serial
number can't be recognised at boot: start it from the network once, or register its MAC address.

Assigning needs `boot.manage`; arming a reinstall needs `boot.approve`. On the command line:
`mydmctl boot assign-profile --profile "Office PCs" --host <id> --device <id>`.

## Processor architectures

Every boot image is for one processor: **x64**, **Arm64** or **32-bit x86**. The MDM reads it from
the ISO's EFI boot files when you add the image (`BOOTX64.EFI`, `BOOTAA64.EFI`, `BOOTIA32.EFI`) and
shows it in the **Processor** column of the Boot images page, where you can also set it for media that
don't say (BIOS-only 32-bit ISOs) or for images added before this was recorded. An image without a
processor is offered to every machine, as before.

Each machine reports its processor at the boot menu (shown under the machine, e.g. "x64, UEFI").
BIOS machines always start the 32-bit BIOS loader, so the boot menu asks the CPU itself whether it is
64-bit. Then:

- When you approve a waiting machine or arm a reinstall, only the profiles whose image fits it are
  offered, and the console says how many were left out. The server refuses the others too, also
  when you give a known machine a profile on the Hardware page.
- Hardware registered in advance hasn't reported a processor yet. If its profile turns out not to
  fit, the machine's screen says so and it boots its own disk; pick a matching profile and start it
  again.
- What fits: an image of the machine's own processor; a 32-bit image also on a 64-bit BIOS PC.
  UEFI firmware starts only loaders of its own kind, so an x64 PC in UEFI mode can't install a 32-bit
  image, and a 64-bit PC with 32-bit UEFI firmware can't boot from the network at all.
- Windows PE gets the MyDM agent built for the image (the current agent MSI of that architecture
  must be uploaded), and the answer file names that architecture. Windows on Arm64 can't be installed
  over the network yet: the Windows PE loader (wimboot) runs on x86 only.

## Troubleshooting

- **The machine shows netboot.xyz's own menu, not MyDM's**: the loader didn't get `local-vars.ipxe`
  from the MDM's TFTP. Check that DHCP's next-server is the MDM and that UDP 69 is open.
- **The Ubuntu installer stops with "out of memory"**: the live installer holds the whole ISO in RAM;
  give the machine at least 8 GB.
- **The answer file is refused**: the installer asks from the machine's address. One address change
  during the install (a new DHCP lease) is allowed; a second needs a new install.
- **Windows PE stops with DISM error 999 ("in-page operation") or 433**: the disk stopped answering
  while the 7 GB image was written. On a physical PC check the disk; on a VMware VM this happens when
  the host's SSD stalls writes for several seconds (nearly full, or busy) and the VM's virtual NVMe
  controller resets: give the VM a SATA disk instead, or free space on the host. Also check the
  machine's disk is at least 64 GB.
- **After the image is applied the machine shows the firmware's boot menu**: some firmware keeps no
  "Windows Boot Manager" entry written from Windows PE. Choose the hard disk there to continue
  (seen once on a VMware VM; Windows setup then finishes normally).
- **A lab-signed agent MSI won't install on a fresh Windows**: add the signing certificate to the
  profile's `windows_trusted_certs` (API setting of the boot profile).
