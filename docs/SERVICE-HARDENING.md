# Windows service hardening

For Linux see [Linux services](#linux-services).

Windows runs many services most PCs never need: Remote Registry, Xbox, fax, media sharing, UPnP
discovery and more. Each one is something that can go wrong or be attacked. MyDM turns them off,
keeps them off, and puts them back when you change your mind. It also protects its own agent
service, so it keeps running when someone on the PC tries to stop it.

Wire details are in [contract §26](contracts/v1.md); the design is in `PLAN.md`, "Windows service
hardening".

<!-- toc:begin -->
**Contents**

- [Quick start](#quick-start)
- [One setting per service](#one-setting-per-service)
  - [Keeping one service on for a group](#keeping-one-service-on-for-a-group)
- [What MyDM refuses](#what-mydm-refuses)
- [Protected services and restarts](#protected-services-and-restarts)
- [Safe apply](#safe-apply)
- [What the device reports](#what-the-device-reports)
- [The fleet's services](#the-fleets-services)
- [Linux services](#linux-services)
- [Protecting the MyDM agent](#protecting-the-mydm-agent)
<!-- toc:end -->

## Quick start

1. **Policies → Start from a template**, pick one of:
   - **Turn off unneeded services (Windows workstations)**: Remote Registry, Fax, Xbox, shop demo,
     offline maps, UPnP and SSDP, media sharing, connection sharing and hotspot, peer-to-peer
     networking, old RPC locator, routing, SNMP, web and FTP servers.
   - **Turn off unneeded services (Windows Server)**: the consumer services Microsoft lists as safe
     to disable on servers, plus Print Spooler on servers and domain controllers.
   - **Turn off unneeded services (Windows 7 to 8.1)**: HomeGroup, Media Center, Remote Registry,
     UPnP, media sharing, Computer Browser, and SMB 1 on both sides. Assign it only to Windows 7 to
     8.1 groups.
   - The **CIS Windows** templates also turn services off the same way.
2. Assign the policy to a **test group** first and check that printing, file sharing and remote
   access still work where people need them.
3. Assign it to the real groups.

![The workstation template's policy: one Windows service setting per service](images/console-policy-services.png)

Every template also turns on the protection of the MyDM agent (below).

## One setting per service

A policy carries one `windows.service@1` setting per service. Its id is the service's short name
in lower case (`spooler`, `remoteregistry`). Each setting can say:

| Field | What it does |
| --- | --- |
| Service name | The short name Windows knows it by (`Spooler`, not "Print Spooler") |
| Start type | Disabled, Manual, Automatic or Automatic (delayed start) |
| Keep it | Stopped or running; a service started or stopped by hand is put back at the next sync |
| Also stop services that depend on it | Otherwise a service others depend on is left running and the setting says which ones |
| If the service isn't installed | Fine (compliant), or report the PC |
| When the service fails | Restart it or the computer; there is no "run a program" on purpose |
| Service SID | Gives the service its own identity (`NT SERVICE\<name>`) for permissions |
| Who may control the service | Windows' default, **Locked** (only SYSTEM may stop, change or delete it), or your own SDDL |
| Only on | Windows builds, editions and roles (workstation, server, domain controller) it applies to |
| Undo if the PC loses contact | On by default (see Safe apply) |

Anything you leave out stays as it is. Changes take effect at once: a service you turn off is
stopped now, not at the next restart.

### Keeping one service on for a group

Because every service is its own setting, the normal policy order decides per service. To keep
Print Spooler on for the print servers while the baseline turns it off everywhere else:

1. Create a policy **Print servers keep spooler** with one `windows.service@1` setting, id
   `spooler`, name `Spooler`, start type Automatic, keep it running.
2. Assign it to the print servers' group with a **higher priority** than the baseline.

## What MyDM refuses

- **Critical services** can't be stopped or disabled, by the console or by the agent: RPC, DCOM,
  sign-in and accounts, the event log, Plug and Play, power, user profiles, the firewall and its
  filtering engine, cryptographic services, DHCP and DNS clients, WMI, Task Scheduler, Windows
  Installer and Modules Installer, Group Policy, and the MyDM agent itself (its own setting is
  `mdm.agent_protection@1`).
- **Drivers** may only be disabled where MyDM lists them as safe (the SMB 1 client `mrxsmb10`);
  a wrong driver keeps Windows from starting.
- **Custom permissions** must keep SYSTEM in full control and may not let Everyone, Users,
  Authenticated Users or Interactive change, stop, pause or delete the service.
- **Warnings:** turning off a service Windows or MyDM relies on (Defender, Windows Update,
  BITS, Workstation, Server, Remote Desktop, Windows Time, Application Identity…) asks you to
  confirm before publishing, and the confirmation is audited.

`GET /api/v1/service-catalog` (`mydmctl services catalog`) lists every service MyDM knows, what
stops working without it, and which of these rules apply.

## Protected services and restarts

Some services refuse changes even from SYSTEM (Defender, Windows Security, Application Identity).
For those the agent writes the start type in the registry; the setting shows **pending a restart**
until Windows has restarted and uses the new start type. The agent never takes ownership of a
service or its key to force a change; if even the registry refuses, the setting is **failed**
with "protected".

## Safe apply

Turning off the wrong service can cut a PC off from the network. If a sync after a change to a
service's start type or state can't reach the server for 30 minutes (**Settings → Agent timing →
Undo service changes after losing contact for**, per group too), the agent puts that service back
and reports the setting **rolled back**. It stays that way until you publish a different value
for that service. A change counts as safe once a later sync has worked.

## What the device reports

| State | Meaning |
| --- | --- |
| Compliant | The service is as the setting says, isn't installed (with "That's fine"), or the setting isn't for this Windows |
| Applied | MyDM changed it this round (also when someone had changed it back by hand) |
| Pending (restart) | A protected service: the new start type takes effect after a restart |
| Failed | Refused (critical, driver), protected, dependents still running, access denied, or rolled back by safe apply |

Agents older than this feature report the settings **unsupported**, which counts as compliant.

## The fleet's services

Every Windows agent reports all its services and drivers (start type, state, account, program).
**Security → Compliance → Services** lists them with the PCs, device groups and policies of each:

![The Services page with the groups that have each service and Add to policy](images/console-services-fleet.png)

The figures above the list (PCs reporting services, with a finding, with a service setting failed,
where safe apply undid a change, waiting for a restart) each open **All devices** with exactly those
PCs (`mydmctl devices list --services finding` and so on). PCs whose agent doesn't report services
are in none of them.

- **PCs**: click the number for the PCs that have the service, each with its start type and state
  there. A PC's name opens its own list of services, its group opens the group.
- **Groups**: the device groups whose PCs have the service, with how many PCs; each opens the group.
- **Add to policy** puts the service into a policy without looking its name up:

  ![Add to policy for Print Spooler](images/console-services-add-to-policy.png)

  1. Choose a policy, or **New policy…**. A policy that has the service already shows what it says
     now, and you change that setting.
  2. Set the start type, whether it is kept running or stopped, and who may control it. Anything
     left as it is stays as it is on each PC. Critical services can't be turned off here either.
  3. **Add to policy** saves it in the policy's **draft**, beside any changes already waiting there.
     Add more services the same way.
  4. **Open** the policy to set the rest (recovery, Windows versions), publish it and assign it to
     groups. No PC changes before that.

It needs the permission to edit policies. The page covers Windows only: Linux agents don't report
systemd units, and MyDM has no setting for them yet.

`GET /api/v1/services` (`mydmctl services list`) counts them across the fleet;
`mydmctl services devices <name>` lists the PCs that have one. Two findings point at classic ways
to gain administrator rights, on every service whether MyDM manages it or not:

- **Unquoted path**: the program path has spaces and no quotes, so Windows tries
  `C:\Program.exe` first.
- **Writable program or folder**: ordinary users may change the service's program or its folder.

Changes to the list (a new service, a changed account or program) show in the device's change
history. Devices with older agents don't send the list and are left out of the counts.

## Linux services

The setting **Linux service** (`linux.systemd_unit@1`) does the same for systemd on Linux: one
setting per service, socket, timer or path, named in full, for example `cups.service`.

1. In a policy choose **Add a setting… → Linux service**. The list shows what your devices report
   and what MyDM knows about each service.
2. Choose what to do: **Block**, **Turn off** or **Keep on**. Tick the services and add them.
3. Publish, and assign the policy to a test group first.

| Field | What it does |
| --- | --- |
| Start at boot | **On**, **Off** (other programs can still start it) or **Blocked** (nothing can start it; systemd calls this masked) |
| Keep it | Stopped or running; a service started or stopped by hand is put back at the next sync. A service that runs once and ends is started at most once per start of the device |
| Also turn off what starts it | On by default. `cups.socket` starts CUPS again with the next print job, so sockets, timers and paths go off with the service. The report names them |
| If the service isn't installed | Fine (compliant), or report the device |
| Undo if the device loses contact | On by default (see [Safe apply](#safe-apply)) |

Names differ between distributions: the SSH server is `ssh.service` on Debian and Ubuntu and
`sshd.service` on Red Hat's family. Add one setting for each; the one that isn't installed counts as
compliant.

**Refused:** turning off the system log, sign-in sessions, the device manager, D-Bus, the text
sign-in on the first console and a few others the device can't start without, and MyDM's own agent.
The network, SSH, the sign-in screen, firewalls, cron and the audit log ask for a confirmation when
you publish.

When a setting fails, its detail starts with the reason:

| Reason | What to do |
| --- | --- |
| `no_install_section` | The service has no start at boot of its own; another one starts it. Use **Blocked** |
| `cannot_mask` | An admin put the unit file in `/etc/systemd/system`, and blocking would overwrite it. Use **Off** |
| `last_run_failed` | A service that runs once failed. Look at `journalctl -u <name>` on the device |
| `rolled_back` | The device lost contact after the change, so the agent undid it. Publish a new value to try again |

**Compliance → Services** has a switch between Windows and Linux. Linux findings are services that
failed, and unit files or programs running as root that someone other than root can change. Devices
without systemd (Alpine, some embedded images) report the setting as not supported and stay out of
the counts. Older agents do the same.

## Protecting the MyDM agent

Always on, from the first agent release with this feature:

- the agent restarts within a minute after a crash or an error exit;
- it runs with its own service SID, `NT SERVICE\MyDMAgent`;
- `C:\ProgramData\MyDM` is open only to SYSTEM, the agent and Administrators.

With the setting **Protect the MyDM agent** (`mdm.agent_protection@1`, on in the service
templates):

- **Lock the agent's service:** administrators can see and start the agent but not stop,
  reconfigure or delete it, and get read-only access to `C:\ProgramData\MyDM`. Updates and
  uninstalls through Windows Installer still work.
- **Restart the agent if it is stopped:** a scheduled task (`\MyDM\Agent watchdog`) starts it at
  boot and every 15 minutes and sets its start type back to automatic.
- **Only report changes:** report what someone changed without putting it back.

Every change to these protections on a PC is reported (`agent_protection` in the device
inventory, with the last tampering), and turning a protection off in a policy is audited. A
determined administrator can still take the service apart; MyDM makes that hard and visible, not
impossible. To repair an install with `mydm-agent enroll --reenroll` while the lock is on, turn
the lock off for that device's group first.
