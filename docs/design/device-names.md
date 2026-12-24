# Device names

<!-- toc:begin -->
**Contents**

- [Purpose](#purpose)
- [Three names](#three-names)
- [Rules](#rules)
- [On the device](#on-the-device)
- [Who may rename](#who-may-rename)
- [Older agents and servers](#older-agents-and-servers)
- [Tests](#tests)
<!-- toc:end -->

**Status: built on `feature/rename-device` (24 Dec 2026).** Asked for by the owner (24 Dec 2026: "Add ability to rename device"). Contract: [§65](../contracts/v1.md). Security path: the agent changes the computer's host name as root or SYSTEM, on a signed command (owner approved 24 Dec 2026). Lab run the same day (`server/deploy/lab-rename-test.py`): Windows 11 12/12, Ubuntu and FreeBSD 14/14 each. Code: `mdm_core::device_name`, `mdm_db::devices` (`set_name`, `inherit_name`), `mdm-api/src/device_names.rs`, agent `host_name.rs`, console `renameDevice.tsx`, `mydmctl devices rename`.

## Purpose

An admin gives a device a name of their own, such as *Front desk* or *PC-0042*. It shows everywhere in MyDM and stays when the device reports in again. On Windows, Linux and FreeBSD the admin can have the computer's own host name changed in the same step.

## Three names

| Field of a device | What it is |
| --- | --- |
| `reported_hostname` | The host name the device reports (on Android, the phone's model) |
| `custom_name` | The name an admin chose; absent when there is none |
| `hostname` | The name shown: `custom_name`, else `reported_hostname` |

`hostname` is what every list, page, export and search read before, so they all show the chosen name without a change of their own. For a device nobody renamed it is what it always was. Code that needs the **machine's** name reads `reported_hostname`: a network reinstall gives the machine that name back, and a chosen name can hold spaces.

```mermaid
flowchart TD
    A[Admin renames the device] --> B{Also the host name?}
    B -- no --> C[custom_name is set]
    B -- yes --> D{Name fits, name is free, agent can do it}
    D -- no --> E[Refused, nothing changes]
    D -- yes --> F[custom_name is set and set_hostname is signed and queued]
    F --> G{Is the computer tied to its name?}
    G -- yes --> H[Command fails with the reason, the name in MyDM stays]
    G -- no --> I[Host name changed, on Windows after a restart]
    I --> J[Inventory in the first round under the new name updates reported_hostname]
```

## Rules

- **Name in MyDM:** up to 64 characters of any script, no control or invisible characters. Two devices may have the same one. An empty name shows the reported name again.
- **Host name:** letters, digits and hyphens, not only digits, no hyphen at either end. At most 15 characters on Windows (the NetBIOS name holds no more) and 63 elsewhere. Refused while another computer in use reports it.
- **Search** finds a device by either name.
- **A record that takes another's place** (same hardware enrolling again, network reinstall, [Replace device](replace-device.md)) keeps the chosen name.

## On the device

- **Windows:** `SetComputerNameExW` sets the DNS and NetBIOS names, used after a restart. The admin can ask for that restart; it goes through the update schedule like **Restart when allowed**.
- **Linux:** `hostnamectl set-hostname`, or `/etc/hostname` and `hostname` without systemd. Loopback lines of `/etc/hosts` that name the machine follow, or `sudo` would wait for a name that doesn't resolve.
- **FreeBSD:** `sysrc hostname=` and `hostname`, with `/etc/hosts` as on Linux.
- A full name such as `old.example.org` keeps its domain part on Linux and FreeBSD.
- **Android:** a device owner can't change the phone's own name, so only the name in MyDM changes.

The agent leaves a computer alone when something else knows it by its name, and says so in the command's result: a PC in an Active Directory domain (a PC joined to Entra ID only can be renamed), a machine with a Kerberos keytab, a Kubernetes node (k3s, RKE2, k0s, MicroK8s, kubeadm) and a Proxmox VE host. The agent checks this, since only the computer knows for certain.

## Who may rename

`POST /api/v1/devices/{id}/rename` needs `device.command` (Owner, Admin, Helpdesk) and the device's group in the caller's scope. The generic commands endpoint refuses `set_hostname`, so the checks can't be passed by. The audit log gets `device.rename` with the new and the previous name, and `device.command.set_hostname` when a command was sent.

## Older agents and servers

- An agent without the capability `set_hostname` is never sent the command: the request is refused with the advice to update the agent or rename in MyDM only. Renaming in MyDM works for every agent.
- An older server ignores the capability.

## Tests

- `mdm_core::device_name`: the rules per platform.
- `mdm-device/tests/device_names_flow.rs`: the name through reports and re-enrollment, search, refusals that change nothing, the signed command, roles.
- `agent/mdm-agent/src/host_name.rs`: every platform with `FakeSys`, tied computers, `/etc/hosts`.
- `console/src/renameDevice.test.ts`.
