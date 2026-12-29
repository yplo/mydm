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
- [Setting up your router](#setting-up-your-router)
  - [Before you change the router](#before-you-change-the-router)
  - [UniFi](#unifi)
  - [pfSense](#pfsense)
  - [OPNsense](#opnsense)
  - [OpenWrt](#openwrt)
  - [Letting MyDM answer (proxyDHCP)](#letting-mydm-answer-proxydhcp)
  - [MyDM on a NAS or behind a reverse proxy](#mydm-on-a-nas-or-behind-a-reverse-proxy)
  - [Checking the setup](#checking-the-setup)
- [The Network boot page](#the-network-boot-page)
  - [Boot images from a folder on the server](#boot-images-from-a-folder-on-the-server)
- [A new machine: pairing from the console](#a-new-machine-pairing-from-the-console)
- [A new machine: enrolment code](#a-new-machine-enrolment-code)
- [Debian](#debian)
- [Windows](#windows)
  - [Windows 7, 8 and 8.1](#windows-7-8-and-81)
- [Serial console](#serial-console)
- [Bazzite and other bootc images](#bazzite-and-other-bootc-images)
- [Recovering a known device](#recovering-a-known-device)
  - [Starting from the network by itself](#starting-from-the-network-by-itself)
- [Machines without a boot profile](#machines-without-a-boot-profile)
- [Registering machines from a list](#registering-machines-from-a-list)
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
  option 93 can only serve one kind of machine, unless
  [MyDM answers itself](#letting-mydm-answer-proxydhcp).
  [Setting up your router](#setting-up-your-router) has the steps for UniFi, pfSense, OPNsense and
  OpenWrt.
- Machines set to try the network before their disk, or started once from the firmware's boot menu
  (**EFI Network**).
- For IPv6: set `MDM_NETBOOT_URL6` to the service's IPv6 address and listen for TFTP on both
  families (`MDM_NETBOOT_TFTP_LISTEN=0.0.0.0:69,[::]:69`); machines that boot over IPv6 then get IPv6
  addresses in every script. The firmware itself must boot over IPv6 (DHCPv6 boot file URL, or UEFI
  HTTP boot), and Ubuntu's and Debian's installers need IPv4 (dual-stack networks are fine); Windows PE,
  Rocky/Alma/RHEL and Fedora (Bazzite) install over IPv6 too.
- On the console's **Network boot** page: a **boot image** (upload the vendor ISO: Ubuntu Server
  live, Debian netinst, Windows 10/11, Rocky/Alma/RHEL DVD, Fedora netinstall for Bazzite and other
  [bootc images](#bazzite-and-other-bootc-images)) and a **boot profile** (image, device group, host name
  rule, time zone, locale, keyboard, local accounts). Use the ISO for the machines' processor: see
  [Processor architectures](#processor-architectures). Viewing the page needs `boot.view`; profiles and
  images need `boot.manage`; approving machines and arming reinstalls need `boot.approve`.

## Setting up your router

MyDM doesn't hand out addresses. Your router, or whatever runs DHCP on the network, has to tell
machines that start from the network where MyDM is. If it can't, or can name only one file,
[MyDM can tell them itself](#letting-mydm-answer-proxydhcp). This section has the settings for
[UniFi](#unifi), [pfSense](#pfsense), [OPNsense](#opnsense) and [OpenWrt](#openwrt). In every
example MyDM is at `192.168.1.5`: use the address of your own server.

**Checked on 12 Dec 2026.** The menu names come from each product's documentation and source code.
The DHCP answers that the pfSense, OPNsense and OpenWrt settings below produce were tested for BIOS,
x64 UEFI and Arm64 UEFI with the same DHCP servers (dnsmasq and Kea) in containers, not on the
routers themselves. OpenWrt's command-line steps were also run on its 24.10.4 and 25.12.0 images. The UniFi labels come from guides and the Ubiquiti community, and may differ a
little in your version.

### Before you change the router

1. **Give MyDM a fixed address** that the machines can reach, and set `MDM_NETBOOT_URL` to it, for
   example `http://192.168.1.5:8081`. Use the address itself, not the name of a reverse proxy.
2. **Put the loaders in `MDM_NETBOOT_DIR`.** They are not in the MyDM image. Download them from
   netboot.xyz and compare their SHA-256 with its list:

   ```sh
   mkdir -p /srv/mydm/netboot && cd /srv/mydm/netboot
   for f in netboot.xyz.kpxe netboot.xyz.efi netboot.xyz-arm64.efi; do
     curl -fLO "https://boot.netboot.xyz/ipxe/$f"
   done
   curl -fLO https://boot.netboot.xyz/ipxe/netboot.xyz-sha256-checksums.txt
   sha256sum netboot.xyz*.kpxe netboot.xyz*.efi
   grep -E 'netboot\.xyz(\.kpxe|\.efi|-arm64\.efi)' netboot.xyz-sha256-checksums.txt
   ```

   Keep the file names as they are. The loader looks at its own name to decide whether to ask MyDM
   for the menu; under another name, or in a sub-folder, it opens netboot.xyz's internet menu.
3. **Open TFTP.** In a container, let MyDM listen on a port above 1024 and publish it as port 69:

   ```sh
   -e MDM_NETBOOT_URL=http://192.168.1.5:8081 \
   -e MDM_NETBOOT_TFTP_LISTEN=0.0.0.0:1069 -p 69:1069/udp \
   -e MDM_NETBOOT_DIR=/netboot -v /srv/mydm/netboot:/netboot:ro
   ```

   The container doesn't run as root, so on Podman and on the host's own network it may not open
   port 69 itself, and the device service then restarts again and again.
4. **Allow the traffic** from the machines' network to MyDM if a firewall or VLAN sits between them:

   | Port on MyDM | Protocol | Used for |
   | --- | --- | --- |
   | 69 | UDP (TFTP) | The loader and the first menu. The answers come from another, high UDP port, so allow replies from any UDP port of the server, or use the firewall's TFTP helper |
   | 8081 | TCP (HTTP) | The boot menu, the installer, the ISO and the enrollment script |
   | The port in `MDM_PUBLIC_URL` | TCP (HTTPS) | Enrollment after the install |

   With these and HTTPS and MQTT you can keep every other port closed:
   [Only PXE, HTTPS and MQTT](PORTS.md#only-pxe-https-and-mqtt).
5. **Turn Secure Boot off** on the machines for the install. The loaders are not signed for it.

Every router needs the same two facts: the **next server** (MyDM's address) and the **file name** for
the machine's firmware. "Next server" is a field of its own in the DHCP answer. DHCP options 66 and
67 are not a replacement: with those alone some machines load the first file, but the loader then asks
the router for MyDM's menu instead of MyDM.

Leave **UEFI HTTP Boot** addresses empty, and choose the machine's **PXE** entry, not its HTTP entry.

### UniFi

This works when the UniFi gateway is the DHCP server of the network.

1. In UniFi Network open **Settings → Networks** and choose the network the machines start in.
2. Under **DHCP**, next to **DHCP Server**, show the options (**DHCP Service Management → Show
   Options** in recent versions; set **Advanced** to **Manual** in older ones).
3. Turn on **Network Boot** and fill in:

   | Field | Value |
   | --- | --- |
   | Server (IP address) | `192.168.1.5` |
   | File name | `netboot.xyz.efi` |

4. Leave **TFTP Server** (option 66) empty. It isn't the same setting and doesn't set the next server.
5. Choose **Apply Changes**.

**UniFi holds one file name per network**, so one network serves one kind of firmware. Choose
`netboot.xyz.efi` for x64 UEFI (most PCs), `netboot.xyz.kpxe` for BIOS or `netboot.xyz-arm64.efi` for
Arm64. If you need more than one kind:

- make a small install network (VLAN) per kind, each with its own file name, or
- change the file name for the time of the install, or
- leave the router as it is and [let MyDM answer](#letting-mydm-answer-proxydhcp), or
- let another DHCP server that can choose by firmware serve the install network, for example
  [dnsmasq](#openwrt), with UniFi's DHCP server off for that network.

### pfSense

1. Open **Services → DHCP Server** and the tab of the interface the machines are on.
2. Find **Network Booting** (choose **Display Advanced** if it is folded) and fill in:

   | Field | Value |
   | --- | --- |
   | Enable Network Booting | ticked |
   | Next Server | `192.168.1.5` |
   | Default BIOS File Name | `netboot.xyz.kpxe` |
   | UEFI 32 bit File Name | empty (netboot.xyz has no loader for it) |
   | UEFI 64 bit File Name | `netboot.xyz.efi` |
   | ARM 32 bit File Name | empty |
   | ARM 64 bit File Name | `netboot.xyz-arm64.efi` |
   | UEFI HTTPBoot URL | empty |
   | Root Path | empty |

3. Choose **Save**, then **Apply Changes**.

pfSense's own text says every file name is needed. Current versions skip the empty ones, and a machine
with 32-bit UEFI then gets the BIOS file, which it can't start. If an older version refuses empty
fields, enter `netboot.xyz.efi` there.

Use pfSense CE 2.8.0 or Plus 24.11 or newer with the Kea DHCP server: older versions with Kea could send
UEFI machines the wrong file. On an older version choose **ISC DHCP** under **System → Advanced →
Networking**. If pfSense relays DHCP to another server, set network boot on that server instead.

### OPNsense

OPNsense has two DHCP servers. Use the one that serves your network: look under **Services** which is
enabled. New installations use Dnsmasq.

**Dnsmasq** (**Services → Dnsmasq DNS & DHCP**):

1. On **DHCP tags** add three tags: `IsBIOS`, `IsEFI64` and `IsARM64`.
2. On **DHCP options** add one entry per row. **Type** is **Match**, **Option** is
   **client-arch [93]**, and **Tag [set]** is the tag:

   | Value | Tag [set] |
   | --- | --- |
   | `0` | `IsBIOS` |
   | `7` | `IsEFI64` |
   | `9` | `IsEFI64` |
   | `11` | `IsARM64` |

3. On **DHCP boot** add one entry per tag. Fill in **both** Servername and Server address:

   | Tag | Filename | Servername | Server address |
   | --- | --- | --- | --- |
   | `IsBIOS` | `netboot.xyz.kpxe` | `192.168.1.5` | `192.168.1.5` |
   | `IsEFI64` | `netboot.xyz.efi` | `192.168.1.5` | `192.168.1.5` |
   | `IsARM64` | `netboot.xyz-arm64.efi` | `192.168.1.5` | `192.168.1.5` |

   With an empty Servername, OPNsense writes the address in the wrong place and the machines are sent
   to the router instead of MyDM.
4. Choose **Apply**.

**Kea** (**Services → KEA DHCP → KEA DHCPv4**, OPNsense 26.1.6 or newer):

1. On **Options** add one entry per row, each with **Match Code** **client-system [93]**, **Match
   Encoding** **uint16**, **Set Code** **bootfile-name [67]** and **Set Encoding** **string**:

   | Match Data | Set Data |
   | --- | --- |
   | `0` | `netboot.xyz.kpxe` |
   | `7` | `netboot.xyz.efi` |
   | `9` | `netboot.xyz.efi` |
   | `11` | `netboot.xyz-arm64.efi` |

2. On **Subnets** edit the machines' subnet. Under **Boot settings** set **Next server** to
   `192.168.1.5` and leave **Boot filename** empty. Select the four entries under **Options**. The
   field **TFTP server** is only option 66 and isn't enough.
3. Choose **Save**, then **Apply**.

### OpenWrt

OpenWrt uses dnsmasq. Leave its own **TFTP server** off: MyDM has one.

**In LuCI** (25.12 or newer), open **Network → DHCP**:

1. On **Tags → Set Tags** add one entry per row:

   | Match this client option (+value) | Tag to set |
   | --- | --- |
   | `option:client-arch,0` | `bios` |
   | `option:client-arch,7` | `efi64` |
   | `option:client-arch,9` | `efi64` |
   | `option:client-arch,11` | `arm64` |

2. On **PXE/TFTP** add one boot entry per tag. Fill in **both** Server name and Server address, or
   OpenWrt ignores the entry without a message:

   | Filename | Server name | Server address | Match this Tag |
   | --- | --- | --- | --- |
   | `netboot.xyz.kpxe` | `mydm` | `192.168.1.5` | `bios` |
   | `netboot.xyz.efi` | `mydm` | `192.168.1.5` | `efi64` |
   | `netboot.xyz-arm64.efi` | `mydm` | `192.168.1.5` | `arm64` |

3. Choose **Save & Apply**.

In LuCI 24.10 the page is **Network → DHCP and DNS**. It has **PXE/TFTP** but no tags, so use the
command line below, or enter a single file name without a tag if all your machines have the same
firmware.

**On the command line** (UCI, every version), sign in with SSH and run this once:

```sh
IP=192.168.1.5
add_match() {
  uci add dhcp match >/dev/null
  uci set dhcp.@match[-1].networkid="$1"
  uci set dhcp.@match[-1].match="option:client-arch,$2"
}
add_boot() {
  uci add dhcp boot >/dev/null
  uci set dhcp.@boot[-1].networkid="$1"
  uci set dhcp.@boot[-1].filename="$2"
  uci set dhcp.@boot[-1].servername='mydm'
  uci set dhcp.@boot[-1].serveraddress="$IP"
}
add_match bios 0
add_match efi64 7
add_match efi64 9
add_match arm64 11
add_boot bios netboot.xyz.kpxe
add_boot efi64 netboot.xyz.efi
add_boot arm64 netboot.xyz-arm64.efi
uci commit dhcp
/etc/init.d/dnsmasq restart
```

`uci show dhcp | grep -E 'match|boot'` lists what is set. Running the commands again adds the entries
a second time; remove extra ones in `/etc/config/dhcp`. Plain dnsmasq without OpenWrt takes the same
settings as these lines:

```
dhcp-match=set:bios,option:client-arch,0
dhcp-match=set:efi64,option:client-arch,7
dhcp-match=set:efi64,option:client-arch,9
dhcp-match=set:arm64,option:client-arch,11
dhcp-boot=tag:bios,netboot.xyz.kpxe,mydm,192.168.1.5
dhcp-boot=tag:efi64,netboot.xyz.efi,mydm,192.168.1.5
dhcp-boot=tag:arm64,netboot.xyz-arm64.efi,mydm,192.168.1.5
```

### Letting MyDM answer (proxyDHCP)

Instead of settings on the router, MyDM can tell machines itself which loader to fetch. This is called
proxyDHCP. The router keeps handing out the addresses. MyDM only adds the loader for the machine's
firmware, and answers nobody but machines that start from the network. It is off unless you turn it on.

**Tested with packets only (25 Dec 2026), not on a network or with real machines.** Try it with one
machine first.

1. Take the network boot settings **off the router**: no next server, no file name. Two answers would
   compete. The router's DHCP itself stays on.
2. Put the loaders in `MDM_NETBOOT_DIR`, as in
   [Before you change the router](#before-you-change-the-router). MyDM offers only what is in that
   folder, under the names there. Machines without a fitting loader get no answer.
3. Set `MDM_NETBOOT_URL` to the server's IPv4 address, such as `http://192.168.1.5:8081`. That address
   is where MyDM sends the machines, for TFTP too. A name works if it resolves to that address when
   MyDM starts.
4. Set `MDM_NETBOOT_PROXYDHCP_LISTEN=0.0.0.0:67`. MyDM then listens on **UDP 67 and 4011**. Keep the
   address `0.0.0.0`: with another one, Linux doesn't pass on the machines' broadcasts.
5. Allow UDP 67, 69 and 4011 and TCP 8081 in the server's firewall, from the install network only.

The log then says `network boot proxyDHCP listening`, and names each machine it answered with its
loader.

**In a container** this needs more than a published port. A machine without an address asks by
broadcast, and broadcasts don't get through a container's port mapping. There are two ways:

- **The host's own network** (`network_mode: host`, `--network host`). Every port of MyDM is then opened
  on the host directly, and `ports:` has no effect. The container isn't root, so the host must allow
  it to open port 67: `sysctl -w net.ipv4.ip_unprivileged_port_start=67` (put the line in
  `/etc/sysctl.d/` to keep it). Any program on that host may then open ports from 67 up. TFTP can
  listen on `0.0.0.0:69` the same way.
- **A DHCP relay.** A router or switch between networks can pass DHCP requests on to a fixed address
  (*DHCP relay*, *IP helper*). Add MyDM's address there beside the DHCP server's. Such requests are
  ordinary packets, so publishing works: `MDM_NETBOOT_PROXYDHCP_LISTEN=0.0.0.0:1067` with
  `-p 67:1067/udp -p 4011:4011/udp`. This is also the way when the machines are on another network
  than MyDM.

**A DHCP server on the same host** already has port 67 (dnsmasq, Kea, Pi-hole, a NAS's DHCP package,
libvirt's networks). MyDM doesn't share the port: it logs `proxyDHCP is off` and runs on without it.
Set network boot in that DHCP server instead, or run MyDM on another machine.

UEFI **HTTP** Boot isn't answered. Choose the machine's PXE entry.

### MyDM on a NAS or behind a reverse proxy

A reverse proxy such as Nginx Proxy Manager is fine for the console, but **network boot must reach
MyDM directly**. The proxy can't carry TFTP, and the boot menu and installers use plain HTTP on port
8081. So:

- The router's next server is the **NAS's own address**, never the proxy's public name.
- Publish port 8081 of the container on the NAS, and set `MDM_NETBOOT_URL` to
  `http://<NAS address>:8081`. Port 8081 also answers other device requests: allow it only from your
  own network and don't forward it from the internet.
- `MDM_PUBLIC_URL` must already work for devices. Otherwise the system installs but can't enroll.

**If the NAS's Docker can't publish TFTP.** Some NAS systems run Docker without its firewall rules
(`--iptables=false`). Docker then passes traffic through a helper program that drops TFTP's answers,
because TFTP normally sends each file from a new port. Set `MDM_NETBOOT_TFTP_SINGLE_PORT=1`: MyDM then
answers from the port the request came to. Publish that port as usual:

```yaml
    environment:
      MDM_NETBOOT_TFTP_LISTEN: "0.0.0.0:1069"
      MDM_NETBOOT_TFTP_SINGLE_PORT: "1"
    ports:
      - "69:1069/udp"
```

With such a Docker all machines seem to come from one address, so their limits are shared. Install a
few machines at a time.

### Checking the setup

1. From a PC on the machines' network, open `http://192.168.1.5:8081/healthz`. It must answer.
2. Fetch the first menu by TFTP and look for MyDM's address in it:
   `curl -s tftp://192.168.1.5/menu.ipxe`.
3. Start one machine from the network (**PXE IPv4** in the firmware's boot menu). It shows
   netboot.xyz's loader for a moment, then MyDM's menu. The first choice is **Boot from the local
   disk**, so nothing is erased.
4. The machine now appears on **Devices → Network boot → Hardware**.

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
  its boot profile, which you can assign here, and [registering hardware in advance](#registering-machines-from-a-list), one by one or from a CSV file.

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

### Boot images from a folder on the server

ISOs that already lie on a NAS share or another disk don't need to go through the browser. Mount the
folder into MyDM's container, read-only, and name it in `MDM_BOOT_IMAGE_DIR`:

```yaml
    environment:
      MDM_BOOT_IMAGE_DIR: /images
    volumes:
      - "/path/to/Disc Images:/images:ro"
```

The server's user (uid 999 in the container) must be able to read it. **Boot images** then lists the
`.iso` files under **From the server's folder**, with subfolders. Check the operating system MyDM read
from the file name, and choose **Add**. MyDM copies the ISO into its own store, checks that it holds
an installer it can start, and adds it. That takes a few minutes for a large ISO; the page shows how
it went. On the command line: `mydmctl boot folder` and `mydmctl boot add-from-folder <path>`.

MyDM installs from its copy, so a file that somebody changes on the share later changes nothing until
you add it again. The copy needs as much space as the ISO. The upload size limit doesn't apply here.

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

## Debian

Upload the **netinst** ISO of Debian 13 as a boot image and make a profile for it. The host name,
language, keyboard, time zone, disk layout, accounts, SSH server and serial console of the profile
work as for Ubuntu.

- **Memory:** the loader puts the whole ISO into the machine's memory, since Debian's installer
  can't fetch its packages from the MDM. Give the machine at least 4 GB. The larger DVD images need
  more than twice their size, so use netinst.
- **What is installed:** a small system without a desktop, with `sudo` and, if the profile asks for
  it, the SSH server. The install needs no internet. Desktops and other packages come from the
  group's policy afterwards.
- **Package sources:** the machine gets Debian's own (`deb.debian.org` and `security.debian.org`) in
  `/etc/apt/sources.list.d/debian.sources`. In a network without internet, point apt at your mirror.
- **Disk:** the first fixed disk is erased; removable disks are left alone.
- **IPv4:** the installer needs it, like Ubuntu's.

```mermaid
sequenceDiagram
  participant P as Machine
  participant M as MyDM
  P->>M: boot menu, install approved
  M-->>P: installer, answer file, scripts and the whole ISO
  Note over P: debian-early.sh mounts the ISO as the installer's CD
  P->>M: installing (the disk is chosen)
  Note over P: Debian is installed from the ISO
  Note over P: debian-late.sh makes the accounts and the first boot
  P->>M: installed
  P->>M: first boot installs the agent and enrolls
```

## Windows

Windows installs through Windows PE from the same ISO: the MDM serves `boot.wim` through wimboot,
and the agent's `pe-install` mode wipes the disk (UEFI/GPT), applies `install.wim` from the MDM,
writes an answer file with the profile's accounts, time zone and language, and makes the agent
install and enroll at first start. Windows setup's own screens are skipped.

![The MyDM network install in Windows PE](images/netboot-windows-11-pe.png)

![Applying the Windows image](images/netboot-windows-11-apply.png)

**The administrator from the policies.** New boot profiles have **Make the administrator from the
group's policies** ticked. The install then makes the local administrator that the policies of the
machine's device group keep (`desktop.credential_rotation@1`), instead of one typed into the
profile, and the agent gives it a password from the credential vault after enrolling. On Linux the
account is locked until then; on Windows it has no password until then and must choose one if
somebody signs in first. If no policy of the group makes an administrator, none is made, because its
password would never be set: the profile page warns about it, and the install's events say so.

The boot profile's **Windows** part chooses the **Edition**, by the name Windows setup shows for it
(for example `Windows 10 Enterprise` or `Windows 7 ULTIMATE`). Left empty, MyDM installs the Pro
edition of the ISO's Windows (Windows 7: Professional), so set it when the ISO has no Pro edition.

The machine restarts into Windows, which finishes setup on its own and starts the agent. The
agent enrolls the device and the install moves to **Compliant**. The profile's accounts are there;
any account other than the administrator chooses its password at its first sign-in.

![Windows starting after the image was applied](images/windows-11-netboot-firstboot.png)
![A profile account signing in for the first time](images/windows-11-netboot-signin.png)
![The Windows device in the console](images/console-netboot-device-enrolled-windows.png)

### Windows 7, 8 and 8.1

These install the same way. The server reads the Windows version from the ISO when you add the
boot image (or takes the version you type). Windows PE then gets the Windows 7 agent build, so
upload `mydm-agent-<version>-windows7-<arch>.msi` under **Apps, Agent releases** first.

Older Windows can't run the agent until a few updates are in. Upload these in the boot profile,
under **Updates to install first**, in this order (in the API: the setting `windows_prereqs`, a list
of `{name, sha256}` pairs of files in the content store):

- `windows6.1-kb4490628-x64.msu` (servicing stack) and `windows6.1-kb4474419-v3-x64.msu` (SHA-2 code signing),
- `ndp48-x86-x64-allos-enu.exe` (.NET Framework 4.8, offline installer),
- `Win7AndW2K8R2-KB3191566-x64.msu` (WMF 5.1, from its zip).

For Windows 8.1 list `Windows8.1-KB2919442-x64.msu` and `Windows8.1-KB2919355-x64.msu` (the
servicing stack and Windows 8.1 Update) and `Win8.1AndW2K12R2-KB3191564-x64.msu` (WMF 5.1).

At first start Windows installs them, restarting twice, and only then installs the agent and
enrolls. This takes 20 to 40 minutes longer than a Windows 10 or 11 install. Windows 8 and 8.1 need
a product key to install unattended: put yours in **Product key**, or Microsoft's generic setup key
for the edition, which installs without activating.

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

## Serial console

Tick **Serial console on the first serial port** in a Linux boot profile to follow the installation in Proxmox VE's xterm.js console or on a console server. The machine needs a serial port: in Proxmox VE **Hardware → Add → Serial Port**. The installed system keeps the kernel's messages and a sign-in prompt on that port. For the boot menu too, and for Windows, use the setting **Serial console** in a policy ([guide](WINDOWS-LINUX.md#serial-console)). The network boot menu itself stays on the screen.

Windows PE has no drivers for Proxmox VE's virtio disk and network card: give a Windows machine a SATA disk and an Intel E1000 card for the installation. A policy can then add the drivers ([guide](WINDOWS-LINUX.md#guest-tools-on-windows)).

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

   Under **How it starts from the network**, choose whether MyDM does step 2 for you:
   [Starting from the network by itself](#starting-from-the-network-by-itself).

   ![Reinstall armed on the device page](images/console-netboot-reinstall-armed.png)

2. Unless MyDM does it, start the device from the network, for example from the firmware's boot menu.

   ![EFI Network in the firmware boot menu](images/netboot-efi-network.png)

3. The machine shows a 10-second warning (any key cancels and boots the disk), then erases the disk
   and installs.

   ![Reinstall warning](images/netboot-reinstall-boot.png)

4. The agent enrolls as the **same device**: same name, same group, same policies, apps and
   accounts. The old record is retired (its certificates are revoked), so the device list shows it
   once.

   ![Installs after the reinstall](images/netboot-installs-recovered.png)
   ![The device back in the device list](images/console-netboot-device-back.png)

### Starting from the network by itself

On a UEFI computer whose agent still runs, nobody has to go to the PC. Choose one of:

- **MyDM restarts it now**: the computer restarts a minute after the agent gets the command and is
  reinstalled. Whoever uses it loses unsaved work.
- **By itself, the next time somebody restarts it**.
- **Somebody starts it from the network by hand**: as before.

The first two erase the device with nobody there to stop it, so they need `device.wipe` as well as
`boot.approve`. The Helpdesk role has only `boot.approve`: it can arm a reinstall for somebody at
the PC to start.

![How it starts from the network](images/console-netboot-start-choice.png)

The agent tells the firmware to start from the network **once**. The firmware forgets that as it
starts, so the normal boot order never changes and nothing has to be put back. **Cancel reinstall**
takes it out again, and so does the agent when the 24 hours are over, also without a connection. A
computer that was switched off all that time still starts from the network once, finds nothing armed
and starts its own disk.

![The firmware trying the network by itself](images/netboot-start-by-itself.png)

*After the restart, the firmware tries the network by itself. If nothing answers, the computer starts from its own disk.*

It works on Windows and Linux. When a computer can't do it, the page says why:

| The page says | What to do |
| --- | --- |
| The agent hasn't told MyDM yet | Update the agent, and wait until it has connected |
| It starts through an older BIOS | Nothing: a BIOS has no standard way to choose the next start. Start it by hand |
| Secure Boot is on | Turn Secure Boot off in the firmware setup. MyDM's loader isn't signed for it yet |
| The firmware offers no network boot | Turn on network boot (PXE, "network stack") in the firmware setup and start the computer again. MyDM only uses an entry that is there |
| The device restarted but didn't reach MyDM's boot menu | Check the cable, and the router's settings as in [Checking the setup](#checking-the-setup). Then cancel and try again |

**BitLocker:** a start from the network that ends on the computer's own disk (nothing answered, or
somebody pressed a key at the warning) can make Windows ask for the recovery key once. It is on the
device's page under **Credentials**, if MyDM manages BitLocker there.

On the command line: `mydmctl devices reinstall <id> --network-start` (add `--restart-now`), and
`--status` to see where it stands.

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

Assigning needs `boot.manage`; arming a reinstall needs `boot.approve`, and starting it remotely `device.wipe` too. On the command line:
`mydmctl boot assign-profile --profile "Office PCs" --host <id> --device <id>`.

## Registering machines from a list

A machine you have unpacked and wired but not started can be registered in advance: it installs its
boot profile at its next network boot, with nobody at the keyboard. **Network boot → Hardware →
Register hardware in advance** adds one; **Import from a CSV file** below it adds a whole delivery
(up to 500 machines per file).

The first row names the columns; other columns are ignored:

| Column | What it holds |
| --- | --- |
| `serial`, `uuid` or `mac` | What the machine is known by: serial number, SMBIOS UUID, or MAC addresses (several separated by `;`, in any usual notation). At least one of the three |
| `profile` | The boot profile's name. Leave it out to use the one picked under **Boot profile for rows that name none** |
| `hostname` | Optional host name; otherwise the profile's rule makes it |

```csv
serial,mac,profile,hostname
5CD1234ABC,00:11:22:AA:BB:CC,Office PCs,front-desk-1
5CD1234ABD,,Office PCs,
```

MyDM checks the file first and shows how many machines it would register and which rows it leaves
out, and why. Nothing is registered until you confirm, because **each registered machine is erased
at its next network boot**. Rows are left out when:

- the machine is already registered, or listed twice;
- an enrolled device runs on it (same serial number, or the machine it was installed on). Use
  [Reinstall](#recovering-a-known-device) on the device's page for those;
- the row names no boot profile or one that doesn't exist, a host name that isn't valid, or a serial
  number that says nothing ("To be filled by O.E.M.").

It needs `boot.manage`, and the import is one entry in the audit log (`boot.host.import`). On the
command line: `mydmctl boot import-hosts machines.csv --profile "Office PCs" --dry-run`, then the
same without `--dry-run`.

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
  Options 66 and 67 alone don't set the next-server. On OPNsense's Dnsmasq the **Servername** field
  must be filled too. The file name must be exactly as in the table, without a folder.
- **The machine finds no boot file or never gets past "Start PXE over IPv4"**: DHCP answered without
  network boot settings. Check that you changed the network the machine is on, that only one DHCP server
  answers there, and on OpenWrt that each boot entry has a **Server name** as well as an address.
- **proxyDHCP is on, but the machine finds no boot file**: look for `proxyDHCP` in the log. *Answered*
  means the answer left MyDM: look at the firewall and at UDP 69 and 4011. *No loader for this
  machine's firmware* means the file is missing in `MDM_NETBOOT_DIR`. Nothing at all means the
  request never arrived: the container isn't on the host's network, or the machine is on another
  network without a relay. See [Letting MyDM answer](#letting-mydm-answer-proxydhcp).
- **TFTP times out**: something between the machine and MyDM blocks UDP 69 or the answers, which come
  from another port. Allow both on the firewall between the networks. On a NAS, see
  [MyDM on a NAS or behind a reverse proxy](#mydm-on-a-nas-or-behind-a-reverse-proxy).
- **MyDM's device service restarts with "Permission denied" after you turned on TFTP**: the container
  may not open port 69. Listen on 1069 and publish it as 69, as in
  [Before you change the router](#before-you-change-the-router).
- **The loader starts but stops at a connection error**: the machine can't reach `MDM_NETBOOT_URL` over
  TCP 8081, or that address is a reverse proxy. Use the server's own address.
- **The firmware refuses the loader, or returns to the boot menu at once**: Secure Boot is on, or the
  file is for other firmware (a BIOS file on a UEFI machine). Turn Secure Boot off for the install and
  compare the file name with the machine's firmware.
- **The system installs but doesn't enroll**: the new system can't reach `MDM_PUBLIC_URL` from the
  install network.
- **The Debian installer asks for installation media, or the machine stops while it loads the ISO**: it
  has too little memory for the ISO. Give it at least 4 GB and use the netinst image.
- **The Ubuntu installer stops with "out of memory"**, or with "No space left on device" while it downloads
  `image.iso` and then "Unable to find a live file system on the network": the live installer holds the
  whole ISO in RAM; give the machine at least 8 GB.
- **An erase stops at "removing previous storage devices"** on Ubuntu: the installer found the old
  system's partitions or LVM volumes still listed after the drives were overwritten. MyDM lets them go
  before overwriting and makes the kernel read the empty drives again. If it still happens, a drive is
  held by something MyDM doesn't know: look at the installer's log on its second console (Alt+F2).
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
