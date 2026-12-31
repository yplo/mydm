# Ports and firewall

Which ports MyDM uses, how to open only the PXE, HTTPS and MQTT ports, how to move a port, and what happens when one is closed. The examples use `mdm.example.org` for the console, `192.168.1.5` for the server and `172.27.0.2` for the reverse proxy: put in your own.

<!-- toc:begin -->
**Contents**

- [All ports](#all-ports)
- [Only PXE, HTTPS and MQTT](#only-pxe-https-and-mqtt)
  - [What works](#what-works)
  - [Setting it up](#setting-it-up)
  - [Keep the plain HTTP ports to the server itself](#keep-the-plain-http-ports-to-the-server-itself)
  - [First run and web admin over HTTPS](#first-run-and-web-admin-over-https)
- [Custom ports](#custom-ports)
- [When a port is closed](#when-a-port-is-closed)
<!-- toc:end -->

## All ports

Ports of the MyDM server container:

| Port | Protocol | Open it to | What it carries | Needed |
| --- | --- | --- | --- | --- |
| 8080 | TCP (HTTP) | Your reverse proxy; admins directly only in a lab | Web console, first-run wizard, admin API `/api/v1`, the sign-in page `/s/…`, the built-in WSUS endpoint for Windows Update and the status page while the server starts | Always, but it can stay internal |
| 8081 | TCP (HTTP) | Your reverse proxy; machines that boot from the network | Enrollment scripts and agent downloads (`/mdm/…`), certificate and revocation list addresses (`/pki/…`), network boot (`/boot/v1`), the built-in WSUS endpoint, and the device API for a proxy that passes on device certificates | Always, but it can stay internal without network boot |
| 8443 | TCP (HTTPS, client certificates) | Devices, branch edges and remote staging machines | The same services as 8081 over TLS from your own root CA: enrollment, sync, app downloads, reports, recovery | Unless devices come [through a reverse proxy on 443](REVERSE-PROXY.md#devices-on-443) |
| 8883 | TCP (MQTT over TLS, client certificates) | Devices | Push, so changes arrive in seconds | No: without it devices ask every 5 minutes |
| 69 | UDP (TFTP) | Machines that boot from the network | The boot loader and the first menu | Only for [network boot](NETBOOT.md) (`MDM_NETBOOT_TFTP_LISTEN`) |
| 123 | UDP (NTP) | Devices and other machines on the network that take their time from MyDM | The time | Only with the time service (`MDM_NTP_LISTEN`); off by default |
| 67 and 4011 | UDP (proxyDHCP) | Machines that boot from the network | Which boot loader fits the machine. Never an address | No: only if [MyDM answers instead of the router](NETBOOT.md#letting-mydm-answer-proxydhcp) (`MDM_NETBOOT_PROXYDHCP_LISTEN`) |
| 8444 (example) | TCP (HTTPS, client certificates) | Browsers on managed devices | [Silent sign-in to web apps](WEB-ADMIN.md) | Only with `MDM_SSO_DEVICE_LISTEN`; you choose the port |

Ports on other machines:

| Port | Where | Who connects |
| --- | --- | --- |
| 443 TCP | Your reverse proxy | Admins and devices ([guide](REVERSE-PROXY.md)) |
| 8081 TCP | A branch [edge](BRANCH-SITES.md) (`MDM_EDGE_LISTEN`) | Devices at that branch |
| 5432 TCP | PostgreSQL | The MyDM container only. Never expose it |
| 3310 TCP | ClamAV, if you use the malware scan | The MyDM container only |

Inside the container, 8078 (staging downloads), 8079 (the API behind the console's port) and 8090 (health check) listen on loopback only. Never publish them.

**Outgoing:** only staging (`MDM_STAGING=connected`) calls the internet, over HTTPS (443), directly or through a proxy. MyDM never hands out addresses: your router does, and tells machines where to boot from, unless you turn on [proxyDHCP](NETBOOT.md#letting-mydm-answer-proxydhcp).

## Only PXE, HTTPS and MQTT

With a reverse proxy, these are the only ports you open:

| Port on the server | Open it to | For |
| --- | --- | --- |
| 443 TCP | Admins and devices, also from the internet | HTTPS: console, first run, enrollment, the device API, downloads |
| 8883 TCP | Devices, also from the internet | MQTT push |
| 69 UDP and 8081 TCP | **Only the network you install machines on** | PXE: TFTP brings the loader, and the loader, installer and ISO then come over plain HTTP |

PXE needs both of its ports. 8081 can't go through the proxy: the installers use plain HTTP, and MyDM ties each install to the machine's own address. With [proxyDHCP](NETBOOT.md#letting-mydm-answer-proxydhcp) also open 67 and 4011 UDP to that network. Leave them all out if you don't use network boot, and then 443 and 8883 are all you open.

**Never open the PXE ports to the internet.** TFTP and plain HTTP have no encryption, and 8081 also answers the other requests in the table above.

### What works

| | With only these ports |
| --- | --- |
| First run, console, `mydmctl`, security keys, single sign-on for admins | Yes, over 443 |
| Enrollment, policies, apps, commands, agent updates, certificate renewal | Yes, over 443 |
| Push | Yes, over 8883 |
| Network installs | Yes, on the install network |
| Windows updates installed by the agent | Yes, over 443 |
| Windows Update asking MyDM's built-in WSUS endpoint | Yes, over 443 on the console's name, which MyDM gives Windows by itself. Leave **Settings → Windows and driver updates → MyDM's address for Windows Update** empty |
| Branch edges and remote staging over HTTPS | No: they need 8443. Remote staging can exchange [through a folder](ADMIN-CLI.md#remote-staging-regular-sync) instead |
| Silent sign-in to web apps | No: it needs its own port, because TLS must end at MyDM. People get the normal sign-in page |

### Setting it up

These steps use Nginx Proxy Manager and `deploy/compose.yml`.

1. Make a network for the proxy, so its address stays the same:

   ```sh
   docker network create --subnet 172.27.0.0/16 proxy
   ```

   Connect Nginx Proxy Manager to it with the fixed address `172.27.0.2` (`ipv4_address` in its compose file) and publish its port 443.
2. Save this as `deploy/compose.ports.yml`. `!override` replaces the published ports of `compose.yml` and needs Docker Compose 2.24.4 or newer; with an older one, edit the list in `compose.yml` itself.

   ```yaml
   services:
     mdm:
       environment:
         MDM_NETBOOT_URL: http://192.168.1.5:8081
         MDM_NETBOOT_TFTP_LISTEN: 0.0.0.0:1069
         MDM_NETBOOT_DIR: /netboot
       ports: !override
         - "8883:8883"
         - "192.168.1.5:69:1069/udp"   # PXE: TFTP
         - "192.168.1.5:8081:8081"     # PXE: boot menu, installer, ISO
       volumes:
         - /srv/mydm/netboot:/netboot:ro
         - /srv/npm/data/mydm/certs:/proxy-certs
       networks:
         default:
         proxy:
           aliases: [MyDM]
   networks:
     proxy:
       external: true
   ```

   Without network boot, leave out the `environment` block, the two PXE ports and the `/netboot` volume.
3. Add to `deploy/mdm.env`, **before the first start**:

   ```sh
   MDM_TRUSTED_PROXIES=172.27.0.2
   MDM_CONSOLE_URL=https://mdm.example.org
   MDM_BOOTSTRAP_URL=https://mdm.example.org
   MDM_PUBLIC_URL=https://mydm-device.mdm.example.org
   MDM_TLS_NAMES=mydm-device.mdm.example.org
   MDM_DEVICE_PROXY_KEYS=<random, 32 characters or more>
   MDM_DEVICE_PROXY_CERT_DIR=/proxy-certs
   ```

4. Set up the two proxy hosts as in [MyDM behind your own reverse proxy](REVERSE-PROXY.md), then start MyDM:

   ```sh
   docker compose -f deploy/compose.yml -f deploy/compose.ports.yml --env-file deploy/mdm.env up -d
   ```

5. In the firewall, allow 443 and 8883 from everywhere you have devices, and 69/udp and 8081 only from the install network. Docker's own rules can let published ports past a host firewall such as `ufw`, so check from another network that 8080, 8081 and 8443 don't answer.
6. Open `https://mdm.example.org` and go through the [first run](FIRST-RUN.md#the-first-run-wizard). The devices' address starts to work once [Key setup](FIRST-RUN.md#key-setup) has made the certificates.

**A way in when the proxy is down:** add `"127.0.0.1:8080:8080"` to the ports. Only the server itself can then open `http://localhost:8080`, for example through an SSH tunnel.

### Keep the plain HTTP ports to the server itself

`deploy/compose.yml` publishes 8080 and 8081 on every address of the host, because an installation without a proxy needs that. When the proxy runs on the same host and connects to `127.0.0.1`, add these lines to `deploy/mdm.env` and run `docker compose up -d` again:

```sh
MDM_PUBLISH_CONSOLE=127.0.0.1:8080
MDM_PUBLISH_HTTP=127.0.0.1:8081   # leave this one out if machines boot from the network
```

Check first that nothing uses the old addresses: devices enrolled with `http://<host>:8081` as the bootstrap address still download from there. A proxy that runs in a container can't reach the host's `127.0.0.1`: use the shared network above instead. MyDM's agent opens no port that other machines can reach. To see and close the ports of your devices, read [Listening ports](LISTENING-PORTS.md).

### First run and web admin over HTTPS

HTTPS is enough for both, through the proxy. The container itself has no HTTPS on 8080, so `https://<host>:8080` can't work, and `http://<host>:8080` is for a lab without a proxy.

If the page shows **502 Bad Gateway** over HTTPS but works over HTTP, MyDM doesn't know your proxy and drops its requests. Set `MDM_TRUSTED_PROXIES` to the proxy's address as MyDM sees it and restart MyDM. If your compose file lists the container's variables one by one, as the README's does, the variable must be in that list too: a value in the env file alone doesn't reach the container.

## Custom ports

When only the outside port changes, change the left side of the mapping (`9443:8443`) and tell MyDM the outside address. The listener inside the container can stay as it is.

| Port | Listener in the container | Where to put the outside address |
| --- | --- | --- |
| Console, 8080 | `MDM_PUBLIC_LISTEN` | `MDM_CONSOLE_URL`, with the port unless it is 443. Security keys and single sign-on depend on it |
| Device HTTP, 8081 | `MDM_DEVICE_LISTEN` | `MDM_BOOTSTRAP_URL` (enrollment scripts), `MDM_NETBOOT_URL` and `MDM_NETBOOT_URL6` (network boot) and `MDM_WSUS_URL` (Windows Update files), each only if it uses this port |
| Device HTTPS, 8443 | `MDM_DEVICE_TLS_LISTEN` | `MDM_PUBLIC_URL`, e.g. `https://mdm.example.org:9443`, and `MDM_PKI_URL` if you set it |
| Push, 8883 | `MDM_BROKER_LISTEN` | The setting **Push port (MQTT)** (Settings → Enrollment and check-in → Agent timing, also per device group) |
| TFTP, 69/udp | `MDM_NETBOOT_TFTP_LISTEN` | Nowhere: it must stay 69 outside, because PXE firmware always asks there. Inside, use a port above 1024, e.g. `69:1069/udp` |
| NTP, 123/udp | `MDM_NTP_LISTEN` | Devices with the agent use whatever address the policy names; other machines usually ask 123. Inside, use a port above 1024, e.g. `123:1123/udp` |
| ProxyDHCP, 67/udp and 4011/udp | `MDM_NETBOOT_PROXYDHCP_LISTEN` (67; 4011 follows by itself) | Nowhere: both numbers are fixed outside. Another port inside works only behind a DHCP relay |
| Silent sign-in | `MDM_SSO_DEVICE_LISTEN` | `MDM_SSO_DEVICE_URL` |
| Branch edge, 8081 | `MDM_EDGE_LISTEN` | The edge's address on the console's **Sites** page |

Before you move a port on a running server:

- **`MDM_PUBLIC_URL`: devices keep the address they enrolled with.** Keep the old port open beside the new one until those devices are enrolled again.
- **The push port reaches devices with their next policy.** Keep 8883 open until they have synced. Until then, and for agents too old for the setting, devices poll.
- Enrollment commands and QR codes you already copied carry the old address. Make new ones.
- If you use the [fail2ban files](../deploy/fail2ban), change the port list in `jail.d/mydm.local` too.

## When a port is closed

Solid lines are the normal way, dotted lines what happens when it doesn't work.

```mermaid
flowchart LR
  ADM["Admins"] -->|"443"| PX["Reverse proxy"]
  PX -->|"8080, internal"| CON["Console and API"]
  PX -->|"8081, internal"| DEV["Device service"]

  AG["Devices"] -->|"443"| PX
  AG -->|"or directly 8443"| DEV
  AG -->|"8883"| MQ["MQTT push"]
  AG -->|"8081 at the branch"| ED["Branch edge"]

  MQ -.->|"closed"| POLL["Ask over HTTPS<br/>every 5 minutes"]
  ED -.->|"no answer or wrong file"| SRV["Download from<br/>the server"]
  PX -.->|"unreachable"| OFF["Keep enforcing the last policy,<br/>retry with longer waits"]

  PXE["Machine booting<br/>from the network"] -->|"69/udp"| TF["TFTP: loader"]
  TF -->|"then 8081"| MENU["Boot menu and installer"]
  MENU -.->|"menu unreachable"| DISK["Boot from the local disk"]
```

| Closed or broken | What happens |
| --- | --- |
| 8883 | Devices ask over HTTPS instead, every 5 minutes (**Check-in interval**, `agent.poll_interval_secs`). They go back to push by themselves |
| 443 (or 8443) | Devices keep enforcing the last policy they got. They try again after 1 minute, then with doubling waits |
| No DNS record for `mydm-device.<console name>` | Devices connect to the console's name instead ([one DNS name](REVERSE-PROXY.md#with-one-dns-name)) |
| A branch edge | Devices download from the next edge, then from the server |
| 8081 during network boot | The loader says the menu can't be reached and boots from the local disk |
| 69/udp | The firmware can't load the boot loader. What it starts next depends on its boot order |

Devices never try another port of the server by themselves: there is no switch from 443 to 8443 or back.
