# Linux systemd units

Design of one part of MyDM. Status: **approved by the owner 16 Dec 2026 with yes to all four decisions below; merged 19 Dec 2026; the templates of decision 3 merged the same day.** It carries [Windows service hardening](windows-service-hardening.md) over to Linux ("Linux units later", decision 1 there). Wire details: [contract §52](../contracts/v1.md). Security path: the agent stops and blocks services as root, so the owner also reviews the code before the merge. The open work is in [`TODO.md`](../../TODO.md).

<!-- toc:begin -->
**Contents**

- [What it does](#what-it-does)
- [What exists today](#what-exists-today)
- [Setting type `linux.systemd_unit@1`](#setting-type-linuxsystemd_unit1)
- [Agent behaviour](#agent-behaviour)
- [Inventory section `systemd_units`](#inventory-section-systemd_units)
- [Catalogue](#catalogue)
- [API, console and command line](#api-console-and-command-line)
- [Older agents and upgrades](#older-agents-and-upgrades)
- [Tests and lab run](#tests-and-lab-run)
- [As built](#as-built)
- [Decisions for the owner](#decisions-for-the-owner)
<!-- toc:end -->

## What it does

1. Linux devices report their systemd services, sockets and timers, with whether they start at boot, whether they run, and what looks unsafe about them.
2. A policy can say for one unit: starts at boot or not, running or stopped, or blocked altogether. The agent keeps it that way and puts the old values back when the setting goes.
3. **Compliance, Services** and a device's **Services** section show Linux beside Windows.

Out of scope: writing or changing unit files and drop-ins (sandboxing such as `ProtectSystem=`), units of a person's own session (`systemctl --user`), and starting jobs on a schedule ([scripts](remote-commands-and-scripts.md) do that).

## What exists today

- `windows.service@1`, the `services` inventory section, the service catalogue, `GET /api/v1/services` and the console pages are Windows only.
- The compliance engine reads a unit's state (`systemctl show`), and the CIS templates for Linux test about 25 units this way, but report only: MyDM has no setting that fixes them.

## Setting type `linux.systemd_unit@1`

One setting per unit, with the unit's full name as the setting's ID, so a higher-priority policy can override one unit (the same shape as `windows.service@1`).

```json
{"type": "linux.systemd_unit@1", "id": "cups.service", "value": {
  "name": "cups.service",
  "startup": "masked",
  "state": "stopped",
  "triggers": true,
  "absent": "ok",
  "safe_apply": true
}}
```

| Field | Values | Left out means |
| --- | --- | --- |
| `name` | unit name ending in `.service`, `.socket` or `.timer`, at most 255 characters, systemd's own character set; instances (`getty@tty1.service`) are fine, bare templates (`getty@.service`) and paths are refused | required |
| `startup` | `enabled` (starts at boot), `disabled` (doesn't, but something else may start it), `masked` (nothing can start it) | leave as it is |
| `state` | `running`, `stopped` | leave as it is |
| `triggers` | bool: with `disabled`, `masked` or `stopped`, treat the sockets and timers that start the unit the same way | `true` |
| `absent` | `ok`, `report` when the unit isn't installed | `ok` |
| `safe_apply` | bool: undo the change when it cuts the device off from the server | `true` |

`triggers` matters because systemd starts services on demand: on Ubuntu, stopping `cups.service` alone lets `cups.socket` start it again with the next print job. The agent reads the unit's `TriggeredBy` and says in the report which units it also changed.

**Refused at publish, and checked again on the device:** `startup: masked` with `state: running`; turning off a unit the catalogue flags `critical`; any setting on MyDM's own units. A unit flagged `warn` needs the same confirmation as a Windows service (`confirm_warnings`), and the warning is audited.

## Agent behaviour

Each round, for each setting:

1. Read the unit with one `systemctl show` (`LoadState`, `UnitFileState`, `ActiveState`, `SubState`, `Type`, `TriggeredBy`, `FragmentPath`).
2. Write down what the unit had, before the first change.
3. Change only what differs: start at boot first (`enable`, `disable`, `mask`, `unmask`), then running or stopped. Arguments go straight to `systemctl` after `--`, never through a shell.
4. Report. When the setting goes, put back the recorded values, also for the sockets and timers that were changed with it.

| Case | What the agent does |
| --- | --- |
| Unit without an install section (`static`, `indirect`, `generated`) asked to be `enabled` or `disabled` | `disabled` is compliant when nothing starts it at boot; otherwise `failed` with `no_install_section`, and the detail says to use `masked` |
| Unit file placed by an admin in `/etc/systemd/system` asked to be `masked` | `failed` with `cannot_mask`: systemd would have to replace the admin's file. Never overwritten |
| Already masked by someone else, setting says `enabled` | Unmasked, and masked again when the setting goes |
| One-shot unit with `state: running` | Compliant when its last run succeeded; never started again and again |
| Unit missing | `absent`: compliant or `failed`, as the setting says |
| No systemd (Alpine, SysV Yocto images, most containers) | `unsupported`, which counts as compliant |

Safe apply, kept on unenroll with `settings: "keep"`, and the report states (`rolled_back`, `refused_critical`, `access_denied`, …) work as in contract §26.1. An uncertain answer from `systemctl` is an error, never "not installed".

## Inventory section `systemd_units`

A section of its own, because the values differ from Windows' and an older server ignores a section it doesn't know.

```json
{"items": [{"name": "cups.service", "description": "CUPS Scheduler", "type": "notify",
  "startup": "enabled", "state": "running", "user": "root",
  "triggered_by": ["cups.socket"], "findings": []}]}
```

- **Which units:** installed services, sockets and timers, at most 2,000. Not devices, mounts, slices, scopes or bare templates.
- **`startup`:** systemd's own word (`enabled`, `disabled`, `masked`, `static`, `indirect`, `generated`, …); **`state`:** `running`, `stopped`, `failed` or `oneshot`. One-shot units always say `oneshot` unless they failed: otherwise every timer would write to the device's change history many times a day.
- **`findings`:** `failed`; `writable_unit` (someone other than root can change the unit file) and `writable_program` (the same for the program it starts, when it runs as root). Both are ways to become root.
- Devices that don't send the section count as "not reported", never as compliant or not (rule 5). Left out of enrollment and dropped on an older server's `400`, like every newer section.

## Catalogue

`schema/inventory/systemd-units.json`, like the Windows one: name, also-known-as names per distribution (`ssh.service` and `sshd.service`), what breaks, flags.

- **`critical`** (can't be turned off): `systemd-journald`, `systemd-logind`, `systemd-udevd`, `dbus` and `dbus-broker`, and the getty on the first console.
- **`warn`:** network services (`NetworkManager`, `systemd-networkd`, `systemd-resolved`, `wpa_supplicant`), `ssh`/`sshd`, display managers, firewalls, `cron`, `auditd`, and units another setting manages (`k3s`, `chrony`, `systemd-timesyncd`, `sssd`, `himmelblaud`), where the text names that setting.
- **Ours** (refused): `mydm-agent.service` and the units the agent writes itself.

## API, console and command line

- `GET /api/v1/services` and `/services/{name}/devices` take `platform=linux`; without it they answer Windows as today. Items for Linux add the counts `masked` and `failed`. `GET /api/v1/service-catalog` takes it too. No new permission, no migration.
- Console: a Windows or Linux switch on **Compliance, Services**; the **Services** section on Linux devices; the service picker in the policy editor for `linux.systemd_unit@1`, with units the fleet reports and the catalogue's warnings.
- `mydmctl services list|devices --platform linux` and `mydmctl service-catalog --platform linux`.

## Older agents and upgrades

An older Linux agent reports the setting `unsupported` (compliant) and sends no section. Nothing changes on a device until a policy carries the setting. Upgrading needs no step by hand.

## Tests and lab run

- Core: name and value checks, catalogue rules, the one-shot rule. Agent with the fake system: each row of the table above, drift, undo, safe apply, triggers. Server: publish refusals and confirmation, the section stored and counted, a device without it left out.
- Lab on Ubuntu 24.04 and Rocky 9: `cups` masked with its socket, put back after a change by hand and restored when the setting goes; a critical unit refused; `sshd` stopped by a setting that cuts the test's own way in, undone by safe apply; inventory unchanged over two idle rounds.

## As built

Lab run on 19 Dec 2026 (`server/deploy/lab-linux-units-test.py`, the real server and agent, devices as systemd containers): Ubuntu 24.04, Rocky 10 and openSUSE Tumbleweed, 85 of 85 checks passed. The way to the server is cut through a service of its own (`lab-link.service`) instead of `sshd`. The first run found that an agent forgot what a round had changed when that change cut the connection, so safe apply had nothing to undo; the agent now saves it before it reports (also for `windows.service@1`).

Three details differ from the text above:

- **`.path` units** count beside sockets and timers: `cups.path` starts CUPS again as soon as a file appears in its folder, so leaving it on would undo the setting.
- **Names** have at most 128 characters, because a setting's ID has.
- **A fifth state, `on_demand`**, for units a socket, timer or D-Bus starts when needed and that don't start at boot. Such services stop again after a while of no use, so their real state would fill the device's change history as one-shots would.

How the agent decides for one unit (`agent/mdm-agent/src/plugins/systemd_units.rs`):

```mermaid
flowchart TD
  A[Read the unit] -->|no clear answer| E[failed, error]
  A -->|not installed| B[absent, ok or failed as the setting says]
  A --> C{Critical or MyDM's own, under any of its names?}
  C -->|yes| F[failed, refused_critical]
  C -->|no| D{Lost contact since the last change?}
  D -->|yes, for 30 minutes| G[Put back, rolled_back]
  D -->|no| H[Sockets, timers and paths: start at boot]
  H --> I[The unit: start at boot]
  I --> J[Sockets, timers and paths: stop]
  J --> K[The unit: stop or start]
  K --> L[applied, or compliant when nothing differed]
```

## Decisions for the owner

The owner said yes to all four on 16 Dec 2026.

1. **Blocking a unit (`masked`)** as a third choice beside on and off at boot. **Recommended: yes.** Without it a disabled service can still be started by another one.
2. **Sockets and timers of a unit follow it by default.** **Recommended: yes**, with a switch to turn that off.
3. **CIS templates:** give the Linux service controls a fix, so the templates turn those services off instead of only reporting them. **Recommended: as a second step after the lab run**, and only in newly made policies; policies made from today's templates stay as they are. *Built 19 Dec 2026:* one setting per unit, `disabled` and `stopped` (the cron daemon and auditd `enabled` and `running`), `absent: ok`, as the Windows templates do it; firewalls stay report-only because turning one on by itself can cut off remote access.
4. **`ssh` and network services** can be turned off after a confirmation instead of being refused. **Recommended: yes**, since many desktops should not run SSH, and safe apply undoes a change that cuts the device off.
