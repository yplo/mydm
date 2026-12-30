# Listening ports: see them, learn which are used, close the rest

> Built on `feature/listening-ports` (27 Dec 2026), contract §79. Asked for by the owner on 27 Dec 2026: monitor incoming listen ports, harden them, make opening a port the exception, and train first. Security path: closing ports, approved by the owner on 28 Dec 2026.

Guide for admins: [Listening ports](../LISTENING-PORTS.md).

<!-- toc:begin -->
**Contents**

- [Decisions](#decisions)
- [Flow](#flow)
- [What the device does](#what-the-device-does)
- [Server and console](#server-and-console)
- [MyDM's own ports](#mydms-own-ports)
- [Checked](#checked)
<!-- toc:end -->

## Decisions

- **Closed is the end state, open is the exception.** Where closing is on, every incoming connection is dropped unless a rule of `desktop.port_exceptions@1` (or an inbound allow rule of `desktop.firewall@1`) covers it. There is no list of "bad ports".
- **Devices train from the upgrade on, and nothing closes by itself** (owner, 27 Dec 2026). An admin checks the proposed exceptions and turns closing on for one device group at a time. `ports.training_days` (14) only says when a group is ready.
- **Outgoing traffic is never touched**, so a device can always reach MyDM, also with a wrong exception, and the change can be undone from the console.
- **The mode is a server setting, not part of the policy.** `ports.hardening` (`off`, `train`, `enforce`; default `train`) with a value per device group travels in `mdm.agent_config@1` as `port_hardening`. A policy only holds exceptions, so taking a policy away can never open a device.
- **Only what others can reach.** Listeners on loopback are counted, not listed.
- **No single addresses leave the device.** Training records networks (/24 and /64), day totals and the program, never who connected.
- Android and FreeBSD are left out: Android apps can't see other apps' ports and a device owner has no firewall; FreeBSD can follow with `pf`.

## Flow

```mermaid
flowchart TB
  START["Agent with this feature starts"] --> TRAIN["Train: list listeners,<br/>count who uses them"]
  TRAIN -->|"inventory section<br/>listening_ports"| SRV["Server: ports of every device,<br/>new ones marked"]
  TRAIN -->|"POST /device/v1/ports/observations<br/>day totals, networks only"| SRV
  SRV --> PROP["Console proposes one exception<br/>per port in use"]
  PROP --> ADMIN{"Admin checks"}
  ADMIN -->|"policy with<br/>desktop.port_exceptions@1"| GROUP["Device group"]
  ADMIN -->|"ports.hardening = enforce<br/>for this group"| GROUP
  GROUP --> CLOSE["Device drops what<br/>no exception covers"]
  CLOSE -->|"dropped connections<br/>are counted too"| SRV
  GROUP -.->|"set back to train"| TRAIN
```

## What the device does

| | Linux | Windows 10 and later, Server 2016 and later |
| --- | --- | --- |
| Listing | `/proc/net` with the socket's process, path and systemd unit; sockets systemd holds for a unit are traced to it | `Get-NetTCPConnection`, `Get-NetUDPEndpoint`, processes and services, hourly |
| Training | An nftables table of MyDM's own, `inet mydm_ports`, counts new incoming connections by port and network. It accepts everything | The Windows firewall's own log (allowed and dropped). Its settings are kept and put back |
| Closing | The same table drops what no exception covers. It runs beside firewalld, ufw and Docker's rules and never changes them | Rules in the local group policy store: inbound default Block, rules made on the PC no longer count, MyDM's exceptions and Windows' core networking do |
| Container ports | Ports Docker and Podman publish are closed and counted in the forward path. Kubernetes' are counted only | — |
| Always open | Answers to outgoing connections, DHCP, ICMP errors, IPv6 neighbour discovery | The same |
| Undo | The table is deleted | MyDM's rules are removed and the profile settings restored |

- **An exception for a program** opens a port while that program, or nobody, listens there. When another program takes the port, it closes.
- **Ports handed out anew** (above the system's ephemeral range start) are kept as one entry per program, with port 0 and `dynamic`. A program that comes back on the same number has a fixed port after all.
- **Rules change without a gap on Windows:** new rules are written first, then the default is switched, then the old ones go. Block rules made on the PC are copied, so closing never opens anything.
- **Written is not closed.** Windows reads the local group policy by itself only every 90 minutes or so. The agent therefore runs `gpupdate` after each change and then asks Windows which rules are in effect. Only when every profile drops by default and ignores the PC's own rules does it report ports as closed; otherwise the device shows a problem (found in the VM run of 28 Dec 2026).
- **Services without an identity.** Windows' firewall recognises a service by the service SID in its process, and most services that don't come with Windows have none, so a rule naming one never matches. The agent gives such a service a rule for its program instead. Where other services run in the same program, such as `svchost.exe`, the rule is limited to the ports and protocol the exception names. An exception without ports is refused there: its ports stay closed, and the device shows why (`warnings`).
- **A program named without a folder** gets its rule once it listens, at the latest an hour later, and keeps it while it doesn't.
- **When it can't be done** (another product's firewall, Windows' firewall switched off, no nftables), the device says so in `problem` and ports count as open. Nothing else on the device is changed.
- **When the agent stops,** closed ports stay closed. After a restart, Windows closes them from the start; on Linux the rules come back when the agent starts, so ports are open for those first seconds.
- **Unenrolling** puts everything back.
- **Training starts over** after a break of more than two days, because a gap would look like "not used".

Rules of a Windows domain's own group policies still count beside MyDM's: an inbound allow rule from the domain keeps a port open that MyDM calls closed.

## Server and console

- Migration `20270102000100_listening_ports`: `device_ports` (one row for each device and port, when it was first seen, when somebody marked it as known) and `port_observations` (day totals). Expand-only.
- A port is **new** when it appears after the device's first report and nobody has marked it as known.
- Proposals join the observations of a group's devices into one rule per program or service and port. Not ticked at first: ports used from the internet, and programs that run from a user's folder.
- Console: **Security → Listening ports**, and the tab **Listening ports** on a device.

## MyDM's own ports

Checked on 27 Dec 2026:

- **The agent** opens no port others can reach. During a browser sign-in it listens on 127.0.0.1 for the answer.
- **The server container** listens for devices on 8443 and 8883. 8080 (console) and 8081 (downloads, network boot) are plain HTTP and only need to be reachable by a reverse proxy or, for 8081, by machines that boot from the network. `deploy/compose.yml` still publishes both on every address, because installations without a proxy need that; `MDM_PUBLISH_CONSOLE` and `MDM_PUBLISH_HTTP` limit them ([Ports and firewall](../PORTS.md#keep-the-plain-http-ports-to-the-server-itself)).
- PostgreSQL is not published. 8078, 8079 and 8090 listen on loopback inside the container.

## Checked

| Check | Result |
| --- | --- |
| Agent and server on Linux, kernel rules in network namespaces, IPv4 | Exceptions reachable, everything else dropped and counted, container ports, undo |
| Windows 11: reading listeners and services | Works on a real PC |
| Windows 11 VM: closing, exceptions, undo (`server/deploy/lab-win-ports-test.py`) | Passed, 15 of 15, on 28 Dec 2026, with the agent's scripts. Earlier runs found the missing policy refresh and the services without an identity |
| The agent itself on Windows 11, on the server's order: training, closing with SSH kept open, a new exception, opening again, unenrolling while closed (`server/deploy/lab-win-ports-agent-test.py`) | Passed, 24 of 24, on 28 Dec 2026: closed 25 seconds after the setting changed, and nothing left behind after the unenroll |
| Windows 11 VM restarted while closed (the same script with `restart`) | Passed, 25 of 25, on 28 Dec 2026: from the shutdown until the agent ran again, the closed port and ping never answered, and SSH worked by its exception |
| Ubuntu 24.04 VM unenrolled while closed (`server/deploy/lab-linux-ports-agent-test.py`) | Passed, 15 of 15, on 28 Dec 2026: the VM's nftables rules were the same as before |
| Linux, IPv4 and IPv6 (`agent/mdm-agent/tests/ports_netns.rs`) | Passed on Ubuntu 24.04 (kernel 6.8) in a virtual machine, 27 Dec 2026 |
