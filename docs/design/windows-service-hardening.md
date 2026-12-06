# Windows service hardening

Design of one part of MyDM (moved from `PLAN.md` on 4 Dec 2026). The order in which work is done is in [`PLAN.md`](../../PLAN.md); the open work items, with checkboxes, are in [`TODO.md`](../../TODO.md).

<!-- toc:begin -->
**Contents**

- [What exists today](#what-exists-today)
- [A. Setting type `windows.service@1`](#a-setting-type-windowsservice1)
- [Inventory section `services` and the services catalogue](#inventory-section-services-and-the-services-catalogue)
- [Baselines and templates](#baselines-and-templates)
- [B. Hardening MyDM's own Windows service](#b-hardening-mydms-own-windows-service)
- [Windows 7, 8 and 8.1](#windows-7-8-and-81)
- [Compliance reporting](#compliance-reporting)
- [Console, API and CLI](#console-api-and-cli)
- [Build steps and exit tests](#build-steps-and-exit-tests)
- [Decisions (approved by the owner on 3 Dec 2026 as recommended, in bold)](#decisions-approved-by-the-owner-on-3-dec-2026-as-recommended-in-bold)
<!-- toc:end -->

(Owner, 3 Dec 2026: plan asked for; the owner approved the plan and all seven decisions below as recommended the same day. Wire spec: contract §26 (`docs/contracts/v1.md`), approved the same day. **Built on branch `feature/service-hardening`** (3 Dec 2026): `mdm_core::services`, agent `plugins/services.rs`, `winsvc.rs`, `protection.rs`, inventory sections, `/api/v1/services`, `/service-catalog`, `mdmctl services`, templates `windows-services-workstation|server|legacy`, CIS templates switched, guide `docs/SERVICE-HARDENING.md`. One change from the table in part B: Administrators keep full control of the state folder unless `service_lock` is on (then read-only), so `mydm-agent enroll --reenroll` by an administrator still repairs an unlocked install. Recovery is three restarts after 60 s each (one delay for all, as the setting carries one). Report states map onto the existing `SettingState`s with the §26 state as the first word of the detail. Lab (5 Dec 2026, `server/deploy/lab-win-services-test.py --reboot` against a branch test server, the VM's MyDMAgent service pointed at the test agent for the run): Windows 11 25H2 VM 25/25: Dnscache refused at publish, the workstation template's services disabled and stopped without a restart, Print Spooler kept by the override, a service started by hand stopped again, Security Center (protected) pending a restart then compliant after it, `sc config MyDMAgent` refused to an administrator with the lock on, the watchdog task present, every start type, the service permissions and the task back when the policies were dropped. Found there: a protected service that defaults to delayed start needs `DelayedAutostart` written with `Start`; and a `mydm-agent sync` run by hand must leave the lock's record for the service to undo. Follow-up runs (5 Dec 2026, same script with `--kill --safe-apply`, `--template`, `--vm`): Windows 11 29/29: the agent's process killed by an administrator was back within two minutes (recovery actions), and with the server cut off right after a policy disabled Telephony, safe apply (1 minute, poll 60 s) put it back after 291 s and reported it rolled back, held while the same value stayed; Windows Server 2025 Standard with `windows-services-server` 24/24. Found there: the lock refuses an administrator's restart of the agent, so the lock is lifted only at the service's next round after the policy drops it (up to the poll interval), and if the agent's state folder is deleted while the lock is on, only SYSTEM (or the MSI's uninstall) can lift it. Still to run: Windows 7 with `windows-services-legacy`, which needs `feature/win7-agent` with main merged in (VM `mdm-pxe-win7`). Security path: service permissions, agent self-protection, a new setting type that can stop parts of Windows; the owner reviews the spec and the code. Builds on the CIS hardening templates, the compliance engine's `service` check, the app allow and block lists, and the unenroll that keeps the hardening.)

Two parts: **(A)** a setting type that hardens Windows services on managed PCs (start type, state, recovery, service SID, permissions), with ready-made baselines and per-service overrides, and **(B)** hardening of MyDM's own Windows service against being stopped, reconfigured or removed by anyone but the agent itself or a signed update. Linux systemd units are out of scope here (follow-up: `linux.systemd_unit@1` and sandboxing options for `mydm-agent.service`).

## What exists today

- The CIS templates set service start types with `windows.registry@1` (`HKLM\SYSTEM\CurrentControlSet\Services\<name>\Start = 4`) and test them with the compliance engine's `service` check (`expect.start`, `absent_ok`). That works but has gaps: a registry `Start` change only takes effect after a reboot and leaves a running service running; nothing reports `pending_reboot`; a service that doesn't exist gets a stray key unless the template marks it not `fixable`; recovery options, service SIDs and service permissions can't be set at all; undo puts back a registry value, not the service's state.
- The agent service `MyDMAgent` is installed by the MSI (`agent/packaging/mdm-agent.wxs`: `ServiceInstall` own process, automatic, LocalSystem) with Windows' default service permissions (Administrators may stop, reconfigure and delete it), no failure recovery actions (a crash leaves it stopped until the next boot), no service SID, and the default ACLs on `C:\Program Files\MyDM` and the state folder under `%ProgramData%`. A local administrator can stop or disable it with one command, and nothing reports that until the PC goes silent.

## A. Setting type `windows.service@1`

**One setting per service.** The setting's `id` is the service's short name in lower case (`spooler`, `remoteregistry`), so the existing merge (contract §5.3: identity `(type, id, scope)`, highest priority wins) gives per-service overrides for free: a baseline policy at low priority disables Print Spooler on every PC, and the print servers' group carries a higher-priority `windows.service@1` with id `spooler` and `startup: automatic`. No new merge rule, no list merging, and the console's group view shows which policy won for each service.

Fields (all optional except `name`; unset means "leave as it is"):

| Field | Values | Notes |
| --- | --- | --- |
| `name` | service short name | Must equal the setting id (case-insensitive); checked at publish |
| `startup` | `disabled`, `manual`, `automatic`, `automatic_delayed` | `ChangeServiceConfigW`; delayed start through `SERVICE_CONFIG_DELAYED_AUTO_START_INFO` |
| `state` | `stopped`, `running` | Enforced each round; `stopped` with `startup: disabled` is the usual pair. Stopping also stops dependent services only when `stop_dependents: true` (default false: the setting is then `failed` with the dependents named) |
| `absent` | `ok` (default), `report` | A service that isn't installed is compliant with `ok`; never creates a service or a stray registry key |
| `recovery` | `{first, second, subsequent: none\|restart\|reboot, reset_days, restart_delay_secs, on_non_crash_exit}` | `SERVICE_CONFIG_FAILURE_ACTIONS` and `_FLAG`. **"Run a program" is not offered** (it would be a way to run code as SYSTEM through a policy) |
| `sid_type` | `none`, `unrestricted`, `restricted` | `SERVICE_CONFIG_SERVICE_SID_INFO`; `restricted` only on an allow-list of services known to work with it (catalogue flag), otherwise refused at publish |
| `permissions` | `{preset: default\|locked\|custom, sddl?}` | The service object's DACL (`SetServiceObjectSecurity`). `locked` = SYSTEM full, Administrators query and start only, Interactive and Service query only. `custom` takes SDDL, parsed and checked at publish: must keep SYSTEM with full control, may not grant write, change-config or delete to Everyone, Users, Authenticated Users or Interactive |
| `os` | `{min_build?, max_build?, editions?, roles?}` | Where the setting applies: Windows build range, editions (`pro`, `enterprise`, `education`, `server`…) and roles (`workstation`, `server`, `domain_controller`). Elsewhere it is reported `not_applicable` (compliant). Lets one baseline cover Windows 7 to 11 and Server |

**Kernel drivers** (type `kernel`/`file_system` services) are in scope only for `startup: disabled` and only for a short list in the catalogue (e.g. `mrxsmb10`, the SMB 1 client on Windows 7 to 8.1); anything else of driver type is refused at publish, because disabling the wrong driver stops the PC from booting.

**Never disabled** (refused at publish, and refused again by the agent): services Windows can't run or stay manageable without (`RpcSs`, `DcomLaunch`, `RpcEptMapper`, `LSM`, `SamSs`, `EventLog`, `PlugPlay`, `Power`, `ProfSvc`, `BFE`, `mpssvc`, `CryptSvc`, `Dhcp`, `Dnscache`, `nsi`, `Winmgmt`, `Schedule`, `TrustedInstaller`, `msiserver`), MyDM's own service, and `Netlogon` on domain members. **Warned** at publish (an admin confirms): `WinDefend` and other security products' services (the security tools inventory tells whether another product protects the PC), `wuauserv`/`UsoSvc`/`BITS` (Windows updates and the WSUS route stop), `LanmanWorkstation`, `TermService` where remote assistance uses RDP, `W32Time` where `desktop.time@1` is set. The lists live in a catalogue (below) shared by server and agent.

**Protected services.** Some services refuse `ChangeServiceConfig` even from SYSTEM (`WinDefend`, `Sense`, `SecurityHealthService`, `WdNisSvc`, `AppIDSvc`, `WaaSMedicSvc`…). For `startup` the agent then writes the `Start` registry value (as the AppLocker work already does for `AppIDSvc`) and reports `pending_reboot` until a restart shows the new start type; if the registry key itself is owned by TrustedInstaller and refuses SYSTEM, the setting is `failed` with reason `protected`. The agent never takes ownership of a key or service to force a change.

**How the agent applies it** (new plugin `plugins/services.rs`, Windows only; Linux reports `unsupported`):

1. Read the current configuration through the Service Control Manager (windows-rs, never PowerShell or WMI, so it is the same on Windows 7's PowerShell 2.0) and record an undo entry the first time the agent changes anything: start type, delayed flag, state, failure actions, SID type, DACL.
2. Apply only what drifted, in the order permissions, SID type, recovery, startup, state.
3. Report per setting: `compliant`, `drifted` (put back this round), `pending_reboot`, `not_applicable`, `absent`, `failed` with a reason (`protected`, `dependents_running`, `access_denied`, `refused_critical`).
4. **Safe apply:** after a round that changed a service's startup or state, the agent watches the next sync. If the server can't be reached for `safe_apply_minutes` (default 30) and it could before the change, it undoes that round's service changes, reports `rolled_back` once it reconnects, and leaves those settings alone until a new policy version arrives (the same idea as the self-update watchdog). Off with `safe_apply: false` per setting.
5. Dropping the setting puts back the recorded values. Unenroll that keeps the hardening (contract §21) keeps `windows.service` (added to `KEEP_ON_UNENROLL`), with the undo records in `kept-settings.json` for `mydm-agent restore-settings`.

**Older agents and older servers (rule 5):** an agent without the plugin reports `windows.service@1` `unsupported` (compliant), so assigning a baseline never makes an older agent non-compliant, least of all the last Windows 7 agent release if it predates the type. The console shows "not applied: agent too old" per device so the admin knows the hardening isn't there.

## Inventory section `services` and the services catalogue

- **Inventory section `services`** (optional, `inventory::NEWER_SECTIONS`, older servers drop it): every service and driver with name, display name, type, start type, delayed flag, state, account, binary path, whether the binary is signed and by whom, SID type, and two findings: **unquoted path with spaces** and **binary or folder writable by non-administrators** (both classic local privilege-escalation paths), reported for every service, managed or not. Diffed per service in the change log, so a service that appears, changes account or changes binary shows up as an `inventory.changed` event.
- **Catalogue `schema/inventory/windows-services.json`** (embedded by `mdm-core`, like the security tools catalogue): known services with display name, what stops working when disabled, Windows versions that have it, default start type per version, flags (`critical`, `warn`, `protected`, `restricted_sid_ok`, `driver_disable_ok`) and references to the CIS recommendation number and Microsoft's guidance on disabling services. Written in our own words, as the CIS templates are.

## Baselines and templates

- **CIS templates switch to `windows.service@1`.** `schema/templates/cis/windows.mjs` section 5 generates `windows.service@1` settings (`startup: disabled`, `state: stopped`, `absent: ok`) instead of `windows.registry@1` `Start` values, and the "not fixable" distinction disappears (absent services are simply compliant). The compliance profile's `service` checks stay as they are. Policies already created from the old templates keep their registry values and keep working; the console offers **Compare and merge** against the new template (rule 7 note in `docs/UPGRADING.md`).
- **New templates** (`schema/templates/`): `windows-services-workstation` (Microsoft's and CIS's "safe to disable" list for Windows 10/11 workstations: Xbox services, Remote Registry, Fax, Retail Demo, Maps, Geolocation where not needed, SSDP/UPnP host, Internet Connection Sharing, Windows Media Player network sharing, Bluetooth only in a stricter "L2" variant), `windows-services-server` (Microsoft's guidance for Server with Desktop Experience, plus Print Spooler off on servers that aren't print servers; the domain controller role is excluded through `os.roles`), and `windows-services-legacy` for Windows 7 to 8.1 (HomeGroup Listener and Provider, Media Center services, SMB 1 client and server, Remote Registry, SSDP). Each template sets `recovery` for nothing and `permissions` for nothing: they only turn services off.
- **Per-service overrides** are a higher-priority policy on the group that needs the service, made from the console with one click on the service ("Keep enabled for group…").

## B. Hardening MyDM's own Windows service

Applied by the agent itself, at install and at every start, and checked every round; reported in a new inventory section `agent_protection` (each protection: on, off, drifted, unsupported), so tampering lands in the change log and fires `inventory.changed`.

| Protection | How | Default |
| --- | --- | --- |
| Recovery actions | Restart after 1 min, 1 min, 5 min; reset after 1 day; also on a non-crash exit (`SERVICE_CONFIG_FAILURE_ACTIONS_FLAG`) | Always on (harmless) |
| Service SID | `unrestricted`, giving the identity `NT SERVICE\MyDMAgent` for ACLs | Always on |
| Folder ACLs | `C:\Program Files\MyDM`: Administrators and SYSTEM full (the MSI needs it), Users read and run. State folder: `NT SERVICE\MyDMAgent` and SYSTEM full, Administrators **read only**, nobody else. The device key and vault material are already sealed; the ACL keeps admins from editing state and policy caches by hand | Always on |
| Service lock | Service DACL preset `locked` on `MyDMAgent`: Administrators may query and start, not stop, pause, reconfigure or delete it. SYSTEM (and so the agent, signed updates and `msiexec` running as the Windows Installer service) keeps full control | On through `mdm.agent_protection@1` |
| Watchdog task | Scheduled task `\MyDM\Agent watchdog` as SYSTEM at boot and every 15 minutes: starts the service if stopped, sets its start type back to automatic | On through `mdm.agent_protection@1` |
| Tray and Ask IT tile | Binaries under Program Files only; the Ask IT DLL registered only while its setting is on (as today); the agent's pipe DACL unchanged | As today |

**Account:** the service stays **LocalSystem**: it manages services, BitLocker, local accounts, user profiles (loading `NTUSER.DAT`), drivers and S4U tokens for Ask IT, which a lesser account can't. To narrow it, a later step sets `SERVICE_CONFIG_REQUIRED_PRIVILEGES_INFO` to the privileges the agent really uses (measured in the lab across every plugin first: at least `SeTcbPrivilege`, `SeAssignPrimaryTokenPrivilege`, `SeIncreaseQuotaPrivilege`, `SeBackupPrivilege`, `SeRestorePrivilege`, `SeSecurityPrivilege`, `SeShutdownPrivilege`, `SeTakeOwnershipPrivilege` only if a plugin proves it needs it), so a compromised agent process holds fewer privileges. Protected Process Light is out of reach (it needs an ELAM driver and Microsoft's signature).

**Setting `mdm.agent_protection@1`** (Windows now, Linux later): `service_lock` (bool), `watchdog` (bool), `uninstall_code` (bool, see open decision 5), `report_only` (bool: report drift without putting it back). Absent setting: the always-on protections only, so behaviour for sites that don't opt in changes only by recovery, SID and ACLs.

**What it can't do, said plainly in the guide:** a local administrator can still take ownership of the service or its key and remove the agent; the protections raise the bar, put it back where they can, and make it visible (change log event, the device's last report shows what was changed, then silence). The server already shows devices that stop checking in.

**Upgrades (rule 7):** the first agent release with these protections applies them on its first start after the update; `docs/UPGRADING.md` says so, and how to undo (`mdm.agent_protection@1` with everything off returns the service DACL and folder ACLs to Windows' defaults; uninstalling the MSI removes the task). The MSI's `ServiceControl` keeps working because `msiexec` runs as SYSTEM.

## Windows 7, 8 and 8.1

- All the APIs used exist since Vista (failure actions and their flag, delayed start, SID type, required privileges, `SetServiceObjectSecurity`); service triggers (7+) are not used. The plugin calls the SCM directly, so PowerShell 2.0 on Windows 7 doesn't matter.
- The service catalogue differs: no Xbox, Maps or Retail Demo services; HomeGroup, Media Center and SMB 1 exist; Remote Registry's default start type differs. The `os.min_build`/`max_build` fields and the `windows-services-legacy` template cover this; settings for services a version doesn't have are `absent` (compliant).
- Fewer protected services (no `WaaSMedicSvc`, `SecurityHealthService`), so fewer `pending_reboot` registry fallbacks.
- Ships with the Windows 7 to 8.1 agent build on `feature/win7-agent` once that is merged; until then those PCs report the type `unsupported`.

## Compliance reporting

- Per-setting states as above in the normal compliance report; `pending_reboot` counts as "needs attention" (amber), `not_applicable` and `absent` as compliant, `rolled_back` and `failed` as non-compliant with the reason.
- The compliance engine's `service` check is unchanged, so CIS profiles in audit mode keep reporting; the profile and the setting agree because they read the same SCM values.
- Console **Compliance** gets a "Services" tile: devices with drifted, failed or rolled-back service settings, and the privilege-escalation findings from the inventory (unquoted paths, writable binaries) as report-only findings.

## Console, API and CLI

- **Policy editor:** `windows.service@1` gets a dedicated editor (`x-editor: "services"`): pick several services at once from the catalogue or from what the fleet reports, each with what it does and what breaks when it's off; it writes one setting per service. Presets "Turn off", "Keep on", "Lock permissions".
- **Device page:** a **Services** section from the inventory (search, filter by start type, state, managed or not, findings), with the policy that manages each service and its state.
- **Fleet view:** `GET /api/v1/services` (services seen across devices with counts per start type and state; `device.view`), `GET /api/v1/services/{name}/devices`; `mydmctl services list|devices`. Overrides are made through the normal policy API; no other new write endpoints.
- RBAC: editing the settings needs `policy.edit` like any setting; `mdm.agent_protection@1` turning protections **off** is audited with a warning in the console.

## Build steps and exit tests

1. Contract §26 (setting types `windows.service@1` and `mdm.agent_protection@1`, inventory sections `services` and `agent_protection`, report states) for the owner's approval; schemas with `x-impact`; catalogue file.
2. Agent plugin with undo and safe apply; `FakeSys` tests for every field and refusal; server publish checks (name = id, never-disable list, driver list, SDDL rules) with tests; `tests/e2e.rs` case.
3. Inventory sections, change log, console editor, device section, fleet endpoint, `mdmctl`.
4. Agent self-protection (always-on part, then `mdm.agent_protection@1`), `docs/UPGRADING.md` entry.
5. CIS generator switched, new templates, `docs/CIS-HARDENING.md` and a new `docs/SERVICE-HARDENING.md`.
6. Later: required-privileges list from a lab measurement; uninstall code if decision 5 says so.

**Exit (lab):** Windows 11 VM: the workstation template turns off its services immediately (no reboot), a service started by hand is stopped again next round, Print Spooler stays on for a group with an override, a protected service reports `pending_reboot` then compliant after a restart, dropping the policy restores every start type, recovery and DACL; disabling `Dnscache` is refused at publish, and a policy that cuts the PC off (a test service set the lab makes critical to networking) is rolled back by safe apply; as a standard admin, `sc stop MyDMAgent` and `sc config MyDMAgent start= disabled` are refused with the lock on, a killed agent process is back within a minute, and the change log shows each attempt. Windows Server 2022/2025 VM with the server template. Windows 7 VM with the legacy template (SMB 1 off, HomeGroup off) once `feature/win7-agent` is on main. An older agent with the template assigned stays compliant (`unsupported`).

## Decisions (approved by the owner on 3 Dec 2026 as recommended, in bold)

1. **Scope:** services on managed PCs plus MyDM's own service, Windows only; Linux units later. **As written.**
2. **Shape:** **one setting per service (overrides through the existing merge)** vs one list setting with its own merge rule.
3. **Always-on agent protections** (recovery, service SID, folder ACLs) **on for every agent from the release that brings them**; the service lock and watchdog opt-in through `mdm.agent_protection@1`, **turned on in the new templates**.
4. **Kernel drivers:** **disable only for a short catalogue list (SMB 1)**, vs not at all.
5. **Uninstall code:** asking for an offline unlock code before the MSI removes the agent needs an MSI custom action, which msitools' wixl may not support. **Spike later; don't promise it now.**
6. **Required privileges:** **measure in the lab and add as step 6**, not in the first release (a missing privilege silently breaks a plugin).
7. **CIS templates:** **regenerate with `windows.service@1`**; policies made from the old templates stay as they are.
