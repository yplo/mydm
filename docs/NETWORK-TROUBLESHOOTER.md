# Network troubleshooter and the MyDM connection

How MyDM keeps devices able to reach it when other settings lock their network down, and what the
agent does by itself when a device has lost MyDM anyway. The designs are
[Keeping devices able to reach MyDM](design/server-access-policy.md) and
[Network troubleshooter on the device](design/network-troubleshooter.md).

> **Built on 21 Dec 2026** (branch `feature/untrusted-template`, waiting for the owner's security
> review). Not lab-run yet. Not built yet: the troubleshooter on Android (its rules are in the app's core and the setting is accepted, but nothing runs them yet; the MyDM connection's VPN part works), the signed `network_check` command, the offline code
> action `network_recovery`, the tray's question before a firewall step (until then the agent goes
> ahead as if nobody answered) and the fleet list of devices that needed recovery. Screenshots to
> take after the lab runs.

<!-- toc:begin -->
**Contents**

- [Two parts](#two-parts)
- [The MyDM connection policy](#the-mydm-connection-policy)
  - [Where the addresses come from](#where-the-addresses-come-from)
  - [What the agent does on each platform](#what-the-agent-does-on-each-platform)
- [The troubleshooter](#the-troubleshooter)
  - [When it runs](#when-it-runs)
  - [What it checks](#what-it-checks)
  - [What it relaxes](#what-it-relaxes)
  - [The setting](#the-setting)
- [On the device](#on-the-device)
- [In the console](#in-the-console)
- [Rules](#rules)
- [Older agents and upgrading](#older-agents-and-upgrading)
<!-- toc:end -->

## Two parts

| | MyDM connection | Network troubleshooter |
| --- | --- | --- |
| What it is | A built-in policy on every device group | A setting in each platform's default policy |
| What it does | Keeps a way out to MyDM's own addresses open, whatever firewall other policies set | Finds out why a device can't reach MyDM, and relaxes MyDM's own settings one area at a time until it can |
| When | Every round, before and after the other network settings | After an hour without MyDM, or when someone asks |
| Setting type | `mdm.server_access@1` | `mdm.network_recovery@1` |
| Platforms | Windows, Linux, FreeBSD, Android | Windows, Linux, FreeBSD (Android not yet) |

Both are new setting types: an older agent reports them `unsupported`, which counts as compliant,
and keeps working as before.

## The MyDM connection policy

**MyDM connection** is a built-in policy, kept by the server like **MyDM roots**. It is on every
device group, the default groups and **Devices without a group** included, at the highest
priority, so no policy you assign can replace it. You can't edit, unassign or delete it, and a
stacked policy can't make an exception to it. What you can change is on **Settings → Devices:
reaching MyDM** (Owner only):

| Setting | Default | Meaning |
| --- | --- | --- |
| **Addresses** | Resolved | Where the addresses devices may always reach come from (see below) |
| **Pinned addresses** | none | IPv4 or IPv6 addresses of the server, comma-separated, for Pinned or Both |
| **Write hosts entries** | off | Put the pinned addresses in each device's hosts file, in a block marked as MyDM's |
| **Routes** | none | Routes devices need to reach MyDM, such as `10.20.0.0/16 via 10.0.0.1` |

The server fills in the names and ports itself when it publishes the policy: the public address,
the device TLS listener, the MQTT broker, branch site edges and the silent sign-in address. It
publishes a new version when one of them changes.

### Where the addresses come from

| Mode | Addresses | When they change |
| --- | --- | --- |
| **Resolved** (default) | The server looks the names up, and the agent again on the device | The server checks every 15 minutes and republishes when the set changes. The agent looks again before each round and after a failed connection, without waiting for a new policy |
| **Pinned** | Only the addresses you enter | Only when you change them |
| **Both** | The addresses you enter, plus what the names resolve to | Both of the above |

On the device, a resolved address is kept at least 24 hours after it was last seen, so a short DNS
outage doesn't close the way out. Choose **Pinned** or **Both** when the server is reached by an
address no name resolves to, or by different addresses inside and outside your network. A pinned
address that turns out wrong cuts devices off until you fix it.

### What the agent does on each platform

| | Windows | Linux | FreeBSD | Android |
| --- | --- | --- | --- | --- |
| Firewall | Outbound allow rules for the agent's own program to MyDM's addresses, in the group policy store, so they work where a policy turns local rules off | An accept rule at the top of each firewall table MyDM writes, and through firewalld or ufw where those run | A `pass out quick` rule in its own pf anchor | No firewall to open. An always-on VPN in lockdown mode lets the agent through |
| Hosts entries | Only when **Write hosts entries** is on | The same | The same | Not used |
| Routes | Added and kept | Added and kept | Added and kept | Not supported |

Only outbound traffic to MyDM's own addresses is opened, and on Windows only for the agent. A route
that leaves MyDM unreachable is undone and reported failed. A firewall of another product (an
antivirus suite's own firewall, an EDR filter) can't be opened by the agent: the setting reports
failed and names the product.

## The troubleshooter

### When it runs

- **By itself**, when the agent hasn't reached MyDM for an hour (**Start after being out of touch
  for**) while the device has a network link, at most every 30 minutes.
- **When the person asks**: **Troubleshoot connection…** in the tray's menu on Windows and Linux.
- **From the command line**: `mydm-agent netcheck` prints the checks; `mydm-agent netcheck
  --recover` also runs the steps below; `--json` prints the report as JSON.

### What it checks

Every check runs, so the report is complete, and each says in plain words what it found: the link
and the device's addresses, the gateway, whether MyDM's names resolve (through the system and the
DNS servers directly), the route MyDM's addresses take and any VPN, a connection to each of MyDM's
addresses and ports from the agent itself, the proxy, the TLS handshake against MyDM's roots (a
TLS-inspecting proxy or a wrong clock shows here), a captive portal, and which firewall rules would
drop the traffic.

### What it relaxes

Only settings that **MyDM itself** applied, through their normal undo; nothing an admin or another
product set on the device is touched. The steps go from narrow to broad, and after each one the
agent tries MyDM again and stops at the first that works:

| Step | What it does |
| --- | --- |
| 1. Reapply | Applies the MyDM connection again, with fresh, pinned and last-known addresses |
| 2. Clock | Fixes the clock from MyDM's signed time |
| 3. Proxy | Tries without the MyDM proxy setting, then with the system's |
| 4. Name resolution | Leaves out MyDM's hosts entries and DNS settings |
| 5. Routes and VPN | Leaves out MyDM's routes and takes an always-on VPN out of lockdown for the agent |
| 6. Firewall | Leaves out MyDM's firewall settings |
| 7. Network hardening | Leaves out the other network values of the hardening templates |

What a step left out comes back once the device has synced, or after **Longest relaxation** (two
hours) even without contact, so blocking MyDM never leaves a device relaxed for good. When MyDM
answers again, the agent sends its report and applies the current policy.

### The setting

`mdm.network_recovery@1` is in each platform's built-in default policy, every step on (owner, 21
Dec 2026: the relaxing parts are optional but on by default). To change it, add the setting to a
policy with a higher priority, or make an exception in a stacked policy:

| Field | Default | Meaning |
| --- | --- | --- |
| **Run the troubleshooter** | on | Off: the agent never runs it by itself; a person can still run the checks |
| **Start after being out of touch for** | 60 minutes | |
| **Run by itself at most every** | 30 minutes | |
| **Recovery steps** | all seven | Which steps may run by itself; leave out the broad ones (firewall, network hardening) for devices that must never relax them |
| **Ask the person before relaxing the firewall** | on | Not asked yet (see the note at the top) |
| **Go ahead without an answer after** | 15 minutes | |
| **Longest relaxation** | 120 minutes | |
| **Send the diagnostics to MyDM** | on | |
| **Steps an offline code may run** | all | For the offline code action, not built yet |

## On the device

**Troubleshoot connection…** shows the checks with a tick or a cross and a sentence each, such as
"Your network blocks the connection to IT", the helpdesk's details, and the report to copy for the
helpdesk. The agent keeps its last ten reports.

## In the console

A Windows, Linux or FreeBSD device's **Connection** section (in its tree on the device page) lists the reports the agent sent:
when and why it ran, each check, which step brought MyDM back, and what was left out and for how
long. Each relaxation is in the audit log as `device.network_relaxed`. The usual fix is an exception
in the device's stacked policy ([Stacked policies](STACKED-POLICIES.md)) or a change on **Settings
→ Devices: reaching MyDM**.

Reports hold no traffic, passwords, proxy credentials or Wi-Fi keys. On personal Android phones the
network details are left out like other network data.

## Rules

- Only outbound access to MyDM's own addresses is ever opened. Nothing inbound.
- Only MyDM's own settings are relaxed, only through their undo, and only for a limited time.
- Every step can be turned off in the setting.
- A device that is relaxed says so in its report, and compliance actions can quarantine it until it
  is whole again.

## Older agents and upgrading

Older agents report both setting types `unsupported` and keep working as before. An older server
doesn't have the report route: the agent keeps its reports and shows them in the tray. What
upgrading changes is in [Upgrading](UPGRADING.md).
