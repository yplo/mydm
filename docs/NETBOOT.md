# Installing and recovering PCs from the network

**Status: on `main`, tested on VMware VMs (1 Dec 2026).** An empty Ubuntu 24.04 VM paired from the
console and installed unattended; the same VM was then reinstalled from its device page and came
back under the same name, in the same group and compliant; an empty Windows 11 25H2 VM installed
through WinPE with an enrolment code and enrolled compliant. Rocky, Alma and RHEL install through kickstart in the same way.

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
  HTTP boot), and Ubuntu's installer needs IPv4 (dual-stack networks are fine); Windows PE and
  Rocky/Alma/RHEL install over IPv6 too.
- On the console's **Network boot** page: a **boot image** (upload the vendor ISO: Ubuntu Server
  live, Windows 10/11, Rocky/Alma/RHEL DVD) and a **boot profile** (image, device group, host name
  rule, time zone, locale, keyboard, local accounts). Use the ISO for the machines' processor: see
  [Processor architectures](#processor-architectures). Viewing the page needs `boot.view`; profiles and
  images need `boot.manage`; approving machines and arming reinstalls need `boot.approve`.

## The Network boot page

The page has five tabs:

- **Machines**: machines waiting at the boot menu for an approval (the tab shows how many), and the
  installs with each step the installer reported.
- **Boot profiles**: one card per profile with its OS, boot image, device group, host name rule and
  accounts. **New boot profile** opens the editor: what to install (pick a boot image), where it goes
  (device group, host name rule), install settings and the local accounts, one row each.
- **Enrollment codes**: create a code for a boot profile (how many machines, how long it stays
  valid), copy or print it, and see how often each code was used.
- **Boot images**: the uploaded ISOs.
- **Hardware**: every machine that booted from the network, with its IP configuration, and
  registering hardware in advance.

A boot profile decides the OS (through its boot image) and the device group. It isn't a policy: the
group's policies, which can mix Windows, Linux and Android settings, reach the device after it
enrolls, and each device applies only its own platform's settings.

![Boot profiles](images/netboot-console-profiles.png)

## A new machine: pairing from the console

1. Start the machine from the network. The MyDM menu names the machine and shows its IPv4 and IPv6
   addresses. Pick a choice with the arrow keys and Enter, or press its number. **1. Boot from the
   local disk** is the default, so a machine nobody is in front of never gets erased.

   ![MyDM boot menu on a new machine](images/netboot-menu-new.png)

   **Show network details** lists the interface's MAC; the IPv4 address and mask, whether it came
   from DHCP or was set statically, the IPv4 gateway and IPv4 DNS server; the IPv6 address and
   prefix with how it was configured (DHCPv6, SLAAC, link-local or static), IPv6 gateway and IPv6 DNS server; the domain and the MDM address the machine uses. The
   console's machine cards and Hardware tab show the same details.

   ![Network details at the boot menu](images/netboot-menu-network.png)

2. Choose **Install: get a pairing number for an admin to approve**. The machine shows a six-digit
   number and waits (Ctrl-C boots its own disk).

   ![Pairing number on the machine's screen](images/netboot-pairing.png)

3. In the console, open **Network boot**. The machine is listed under **Waiting machines** with its
   model, serial number, MAC and network details. Type the six digits from its screen (this proves
   you are approving the machine in front of you), pick the boot profile (each tile shows its OS and
   group), optionally a host name, and choose **Approve and install**.

   ![Waiting machines in the console](images/netboot-console-waiting.png)

   The Hardware tab lists every machine that booted from the network with the same details.

   ![Hardware with each machine's IPv4 and IPv6 configuration](images/netboot-console-hardware.png)

4. The machine shows what it will install (boot profile, OS, host name) and a 10-second warning
   before the disk is erased; any key cancels and boots the disk.

   ![Before the install starts](images/netboot-install-start.png)

   Then the machine continues by itself. Ubuntu fetches the installer and the ISO from the MDM and
   installs unattended; **Installs** shows each step as the installer reports it.

   ![Ubuntu fetching the ISO from the MDM](images/netboot-ubuntu-download.png)
   ![Ubuntu's unattended installer](images/netboot-ubuntu-installer.png)
   ![Installs: installing](images/netboot-console-installing.png)

5. The machine reboots into the new system and the agent enrolls. The install moves to
   **Enrolled**, then **Compliant** once the first compliance report arrives.

   ![First boot with the MyDM agent](images/netboot-ubuntu-firstboot.png)

6. The device page shows the new device in its group, with the profile's apps installed and the
   admin account's password already rotated and escrowed.

   ![The new device in the console](images/netboot-device-enrolled.png)

## A new machine: enrolment code

For a batch of machines, or when no admin is at the console, create a code on the **Enrollment
codes** tab: pick the boot profile, how many machines it may install and how long it stays valid (up
to 7 days). The code is shown once, large, with **Copy** and **Print card** (a card with the code and
the three steps for the person at the machine). The code decides what is installed: its boot
profile's OS and group. At the boot menu choose **Install: enter an enrolment code** and type it;
dashes are optional. The machine shows the boot profile and OS it will install, and the install
starts after the 10-second warning. Revoke the code when the batch is done.

![Creating an enrolment code](images/netboot-console-codes.png)
![Typing the code at the machine](images/netboot-code-entry.png)

![Typing an enrolment code; Windows PE starts](images/netboot-windows-code.png)

## Windows

Windows installs through Windows PE from the same ISO: the MDM serves `boot.wim` through wimboot,
and the agent's `pe-install` mode wipes the disk (UEFI/GPT), applies `install.wim` from the MDM,
writes an answer file with the profile's accounts, time zone and language, and makes the agent
install and enroll at first start. Windows setup's own screens are skipped.

![The MyDM network install in Windows PE](images/netboot-windows-pe.png)

![Applying the Windows image](images/netboot-windows-apply.png)

The machine restarts into Windows, which finishes setup on its own and starts the agent. The
agent enrolls the device and the install moves to **Compliant**. The profile's accounts are there;
any account other than the administrator chooses its password at its first sign-in.

![Windows starting after the image was applied](images/netboot-windows-firstboot.png)
![A profile account signing in for the first time](images/netboot-windows-signin.png)
![The Windows device in the console](images/netboot-device-enrolled-windows.png)

## Recovering a known device

A known device boots its own disk unless you arm a reinstall:

1. On the device page, under **Reinstall from the network**, pick a boot profile (or keep the one it
   was installed with) and choose **Reinstall at next network boot**. Only boot profiles of the
   device's own OS family are offered: the device keeps its record, so a reinstall can't turn a
   Linux PC into a Windows one (enroll it as a new machine for that). The reinstall stays armed for
   24 hours, and **Cancel reinstall** disarms it.

   ![Reinstall armed on the device page](images/netboot-reinstall-armed.png)

2. Start the device from the network, for example from the firmware's boot menu.

   ![EFI Network in the firmware boot menu](images/netboot-efi-network.png)

3. The machine shows a 10-second warning (any key cancels and boots the disk), then erases the disk
   and installs.

   ![Reinstall warning](images/netboot-reinstall-boot.png)

4. The agent enrolls as the **same device**: same name, same group, same policies, apps and
   accounts. The old record is retired (its certificates are revoked), so the device list shows it
   once.

   ![Installs after the reinstall](images/netboot-installs-recovered.png)
   ![The device back in the device list](images/netboot-device-back.png)

## Processor architectures

Every boot image is for one processor: **x64**, **Arm64** or **32-bit x86**. The MDM reads it from
the ISO's EFI boot files when you add the image (`BOOTX64.EFI`, `BOOTAA64.EFI`, `BOOTIA32.EFI`) and
shows it in the **Processor** column of the Boot images tab, where you can also set it for media that
don't say (BIOS-only 32-bit ISOs) or for images added before this was recorded. An image without a
processor is offered to every machine, as before.

Each machine reports its processor at the boot menu (shown under the machine, e.g. "x64, UEFI").
BIOS machines always start the 32-bit BIOS loader, so the boot menu asks the CPU itself whether it is
64-bit. Then:

- When you approve a waiting machine or arm a reinstall, only the profiles whose image fits it are
  offered, and the console says how many were left out. The server refuses the others too, also
  when you give a known machine a profile on the Hardware tab.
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
