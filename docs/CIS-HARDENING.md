# CIS hardening templates

MyDM ships ready-made hardening policies for Windows 11, Windows Server member servers, Ubuntu 24.04, the Red Hat Enterprise Linux 9 family (RHEL, Rocky Linux, AlmaLinux) and Android, each at **Level 1** (essential hardening that keeps a device fully usable) and **Level 2** (stricter, for high-security devices; it holds all of Level 1). They follow the recommendations of the CIS Benchmarks, so a device that has one applied can be checked against the benchmark recommendation by recommendation.

> These templates are written by MyDM. They name CIS recommendation numbers so you can look each one up in your own copy of the benchmark, but they don't contain CIS's text and are not produced, certified or endorsed by CIS. For the complete, licensed benchmark content, import your CIS SecureSuite XCCDF/OVAL files on the **Compliance** page.

<!-- toc:begin -->
**Contents**

- [What is in a template](#what-is-in-a-template)
- [Applying a template](#applying-a-template)
- [Things to know](#things-to-know)
- [Microsoft security baselines](#microsoft-security-baselines)
- [Compliance by framework](#compliance-by-framework)
- [Tested](#tested)
- [For developers](#for-developers)
- [Services in the Windows templates](#services-in-the-windows-templates)
<!-- toc:end -->

## What is in a template

Each desktop template is a normal policy with two kinds of settings:

| Part | What it does |
| --- | --- |
| **Enforcing settings** | Settings MyDM applies and keeps in place, like any other policy setting. Windows: `windows.security_policy@1` (password and lockout policy, user rights, advanced audit policy, security options), `windows.group_policy@1` (Administrative Template values for the computer and for every user, written to Registry.pol as the Group Policy editor does, including the Defender Firewall profiles) and `windows.registry@1` (start type of services Level 1 or 2 turns off). Linux: `linux.sysctl@1` (kernel network and process parameters), `desktop.password@1` (password length, classes, history, lockout and age) and, on workstations, `desktop.screen_lock@1`. |
| **Compliance profile** | A `desktop.compliance_profile@1` setting in **audit** mode that tests every recommendation in the template once a day and after every policy change, and reports pass or fail per rule on the **Compliance** page and the device page. Each rule names its CIS recommendation number and level. |

Recommendations that MyDM has no setting for yet are **report-only**: the profile tests and reports them, but nothing changes them on the device. Each template's description says how many of its rules are enforced and how many are report-only. On Linux most of the benchmark is report-only today (kernel modules, separate partitions, services, SSH server options, sudo, file permissions, auditd), because MyDM has no setting types that edit those files yet; on Windows almost everything is enforced, apart from site-specific items (renaming the Administrator and Guest accounts, the sign-in message) and the Windows Update items, which MyDM's own update settings manage.

Android devices have no compliance profile: the Android templates are lists of settings (screen lock and passcode, lock-screen features, developer options, USB and safe boot, automatic system updates) that the Android agent enforces and reports one by one.

| Template | Benchmark (version, profile) | Rules (L1 / L2) |
| --- | --- | --- |
| Windows 11 hardening | CIS Microsoft Windows 11 Enterprise v3.0.0 | 337 / 399 |
| Windows Server hardening (member server) | CIS Microsoft Windows Server 2022 v3.0.0, Member Server; also fits Windows Server 2025 | 291 / 321 |
| Ubuntu 24.04 server / workstation | CIS Ubuntu Linux 24.04 LTS v1.0.0, Server / Workstation | 130 / 163, 125 / 161 |
| RHEL 9 family server / workstation | CIS Red Hat Enterprise Linux 9 v2.0.0, Server / Workstation | 127 / 160, 122 / 159 |
| Android hardening | Device-management items of the CIS Google Android Benchmark | settings only |

## Applying a template

1. Open **Policies**, scroll to **Start from a template** and pick the platform tab. The **CIS hardening** group lists the templates with their benchmark, number of settings and number of checks.
2. Click **Use template**. MyDM creates a policy, publishes its first version and opens it. Nothing changes on any device until you assign the policy to a group.
3. Read the settings, change what your site needs, and turn off rules that don't apply with **tailoring** in the compliance profile (each with a reason, so auditors see why). The profile's rules are a table in the policy editor: search them, filter by severity, framework or state, untick **On** to turn a rule off, or **Change value** to expect another value (registry, kernel parameter and security policy checks, keeping the rule's comparison); the reason shows under the rule, and the arrow button takes it back to the benchmark. **Edit as JSON** and **Load from a file** stay for anything else. Typical changes:
   - Windows: give *Create symbolic links* to Virtual Machines on Hyper-V hosts; keep Remote Desktop or the Server service on Level 2 machines that need them; write your own sign-in message.
   - Linux: on container hosts and routers, remove `net.ipv4.ip_forward` from the kernel parameters setting and turn its rule off; on Ubuntu Level 2 keep `squashfs` loadable if you use snaps.
4. Assign the policy to a **test group** first. Watch the **Compliance** page: enforced rules turn green after the next sync, report-only rules show what is left to fix by hand.
5. Roll it out to the remaining groups. To undo, unassign the policy: every enforced value goes back to what the device had before.

The compliance profile stays in audit mode. Switching it to **enforce** changes nothing extra on Windows and Linux, because every remediation in it is already a setting of the same policy, and a setting the policy sets always wins over a remediation.

## Things to know

- **Hardening can lock people out.** Windows Level 1 denies network sign-in to local accounts, requires NTLMv2 and SMB signing and blocks AutoPlay; Level 2 also turns off the Print Spooler, Remote Desktop, Remote Registry, WinRM, file sharing, Bluetooth, IPv6, the camera and location. Linux Level 2 turns off more kernel modules (USB storage on workstations, squashfs, udf, dccp, sctp). Test before rolling out.
- **Remote management of Windows.** Level 1 blocks inbound connections by default on every firewall profile and, on the **Public** profile, ignores firewall rules created on the PC itself (only policy rules count). If you reach PCs over SSH, WinRM or RDP on a network Windows calls Public, add a firewall rule for it through group policy first, or turn the two Public-profile rules off. It also denies network sign-in to local accounts (*Deny access to this computer from the network*), which blocks SSH and SMB sign-in with a local account: remove *Local account* from that right where you need it. MyDM's own agent connects outwards and isn't affected.
- **Windows user rights are checked exactly.** A user right that has an extra account (an application's service account, Hyper-V's Virtual Machines group) fails its rule; add the account to the setting and tailor the rule.
- **Linux checks read the main configuration file.** SSH rules read `/etc/ssh/sshd_config` and sudo rules read `/etc/sudoers`, not their `.d` drop-in directories. Password rules read the files MyDM's password setting writes (`/etc/security/pwquality.conf.d/90-mydm.conf`, `faillock.conf`, `pwhistory.conf`, `login.defs`). The PAM modules must be enabled (`pam-auth-update` on Ubuntu, `authselect` on RHEL); the password setting reports which one is missing.
- **Optional partitions:** CIS puts the mount options of `/home`, `/var`, `/var/tmp`, `/var/log` and `/var/log/audit` in Level 1 "if the partition exists". MyDM's mount check has no "only if mounted" yet, so these option rules are in Level 2, together with the separate-partition rules.
- **Older agents** that don't know a check type report those rules as unsupported, never as failed.
- **Recommendation numbers** follow the benchmark versions in the table above. CIS renumbers between versions; the rule IDs in MyDM are stable names (for example `so-ntlmv2-only`), so a newer benchmark only changes the numbers shown.

## Microsoft security baselines

Microsoft publishes its own recommended Windows settings as GPO backups in the **Security Compliance Toolkit** (SCT). MyDM offers them two ways:

- **Ready-made templates** under **Start from a template** on the Policies page, made from the SCT releases named below. Like the CIS templates, each one is the enforcing settings plus a compliance profile in audit mode testing every setting, with rules that cite the baseline release and setting (framework `ms_security_baseline`):

  | Template | Follows | GPOs it combines | Rules tested |
  | --- | --- | --- | --- |
  | `ms-baseline-windows11` | Windows 11 v26H2 Security Baseline v2 | Computer, User, Domain Security, Defender Antivirus, Credential Guard, and Microsoft's change for PCs that are not domain members | 278 |
  | `ms-baseline-windows-server-member` | Windows Server 2025 Security Baseline 2602 | Member Server, Domain Security, Defender Antivirus, Member Server Credential Guard | 223 |
  | `ms-baseline-windows-server-dc` | Windows Server 2025 Security Baseline 2602 | Domain Controller, Domain Security, Defender Antivirus, Domain Controller Virtualization Based Security | 235 |

  Internet Explorer 11 (retired) and the BitLocker GPO are left out: turn BitLocker on with **Disk encryption** (`mdm.disk_encryption@1`), which escrows the recovery key first. The Windows 11 template includes Microsoft's change for PCs that are not domain members (local accounts may sign in over the network and through Remote Desktop), as Microsoft's own install script applies it to such PCs; the server templates don't, since member servers and domain controllers are domain members. The templates are not published or endorsed by Microsoft.

- **Import of Microsoft's own files**, so you can follow a new release (or the Edge and Microsoft 365 Apps baselines) the day Microsoft publishes it, without waiting for a MyDM update. MyDM doesn't ship Microsoft's files: you download the baseline you want (for example *Windows 11 version 26H2 Security Baseline*) and import it.

To import a baseline:


1. Open **Compliance**, tab **Import**, section **Import a Microsoft security baseline**, and pick the zip (or a zipped GPO backup folder). Optionally name the release (for example `Windows 11 25H2`); otherwise it comes from the GPO names.
2. Click **Convert**. MyDM reads each GPO's Administrative Template values (`registry.pol`, computer and user), its security template (`GptTmpl.inf`: account policies, user rights, security options, service start types) and its advanced audit policy (`audit.csv`), and shows what it made of them. A baseline zip holds several GPOs (computer, user, Defender, domain controller, member server…): tick the ones you want and convert again. Where two GPOs set the same value, the later one wins, as in Windows.
3. Check the summary: how many settings are tested, enforced and report-only, and the list of items MyDM doesn't set, each with the reason (for example service permissions, Kerberos policy that only applies to domain controllers, registry values of a binary type). Nothing is dropped silently.
4. Click **Create a policy from this baseline**. As with a template, MyDM publishes the policy's first version unassigned; read it, tailor rules, assign it to a test group, then roll it out.

The policy holds `windows.group_policy@1` (computer values, and user values applied for every user), `windows.security_policy@1`, and a `desktop.compliance_profile@1` in audit mode whose rules cite the baseline release and setting (framework `ms_security_baseline`). Service start types are checked but not changed (setting one on a service that isn't installed would create a stray key); add them to a `windows.registry@1` setting where you want them enforced. Per-user values are enforced for every user but can't be tested per user, so they have no rule.

From the command line: `mydmctl compliance import-baseline <zip> [--gpo NAME]… [--release R] [--out template.json] [--create-policy]` (`docs/ADMIN-CLI.md`).

If a group has both a CIS template and a Microsoft baseline, settings the two set differently follow the policies' priority, as for any two policies; **Compare** on the Policies page lists where they differ.

## Compliance by framework

**Compliance**, tab **By framework**, shows each framework and release the fleet's compliance profiles cite (Microsoft security baseline, CIS, PCI DSS, NIST and others): devices passing (none of that framework's controls failing), devices failing, devices **not reporting** (in a group with such a profile but no result yet, for example an agent too old to test profiles; never counted as failing) and the controls failing. Click a row for the controls failing most, with the expected value and the number of devices; **Export for review** saves every control with its devices failing and passing as an .xlsx workbook (one sheet per framework) or CSV for auditors. `mydmctl compliance frameworks [framework] [--device ID]` shows the same, and per device the expected and found value of each control.

**Signed evidence reports.** Tab **Evidence** (optionally one device group, framework or profile) downloads a zip for auditors: `results.csv` with each device's latest result of every rule and the framework controls it serves, `report.pdf` (the same for people: totals, a line per device and every rule that failed), `evidence.json` (the server's signed statement of both files' SHA-256, with the key manifests) and a README. Auditors check it on their own computer, without signing in: `mydmctl compliance verify-evidence report.zip --root <kid>:<public key>`. Give them the trust root public key yourself (the tab shows the command with your active roots), not with the report; a changed, missing or added file fails the check. Every report is in the audit log (`compliance.evidence`). `mydmctl compliance evidence -f report.zip` makes one from the command line.

## Tested

On the lab VMs (1 Dec 2026), with a second agent beside the VM's own: Windows 11 25H2 Level 1 and Level 2 passed every enforced rule (315 and 372) and put every value back when the policy was dropped; Ubuntu 24.04 server Level 1 passed all 33 enforced rules. On a stock Ubuntu cloud image the report-only rules show what is left to do by hand: no separate `/tmp`, `libpam-pwquality` not installed (so the password setting also reports that PAM doesn't use the rules yet), SSH options not set explicitly in `sshd_config`, cron permissions, apport enabled, AIDE not installed. On an Android 15 emulator (API 35, `android/scripts/cis-emulator-test.sh`) both Android templates applied every setting: screen timeout, safe boot, USB file transfer and, at Level 2, external media, extra users and NFC beam restrictions; the passcode setting stays *pending* until the user sets a passcode that meets the rules (a 6-digit PIN at Level 1, 8 digits at Level 2, with no runs like 1357) and turns compliant once they do; dropping the policy lifts the restrictions. The templates also turn off USB debugging, which ends any adb session to the device (the lab script leaves that one restriction out). Windows Server 2025 (Standard, Desktop Experience, not domain-joined) passed every enforced rule of the member-server templates (280 at Level 1, 310 at Level 2) and put every value back when the policy was dropped. Windows Server 2022 passed all but one (279 and 309): *the built-in Administrator can be locked out* stays failed, because Server 2022 doesn't report that setting at all; the rule is kept, so on Server 2022 either accept that failure or turn the rule off with tailoring. RHEL 9 hasn't been run on a lab machine yet.

Microsoft security baseline templates (4 Dec 2026, `server/deploy/lab-win-cis-test.py --template ms-baseline-windows11`, second agent against a branch test server): on Windows 11 25H2 (not domain-joined) all 271 enforced settings of `ms-baseline-windows11` passed, and every value came back when the policy was dropped (16/16). The lab turns off three rules so SSH keeps working (network sign-in for local accounts, local firewall rules on the Public profile). The four report-only rules failing are the Xbox services' start types, which the baseline checks but MyDM doesn't change. On Windows Server 2025 Standard (Desktop Experience, not domain-joined) all 222 enforced settings of `ms-baseline-windows-server-member` passed and every value came back (16/16). The domain controller template hasn't been run on a lab machine (it needs a domain). An imported SCT zip goes through the same converter as these templates, so it sets and checks the same values.

## For developers

The Microsoft baseline templates `schema/templates/ms-baseline-*.json` are generated too, by the same code as the import: `schema/templates/msbaseline/*.json` holds what each GPO of a baseline sets in readable form (registry values, security template and audit lines), and `cargo run -p mdm-admx --example msbaseline -- build` runs `mdm_admx::gpo::convert` over it, so a template is exactly what importing that SCT release gives. To follow a new release, download it and run `cargo run -p mdm-admx --example msbaseline -- list <zip>`, then `extract <zip> schema/templates/msbaseline/<name>.json --id … --name … --release … --source … --gpo …` (the command line of each current file is in its `source` and `gpos`; `--delta` adds Microsoft's change for PCs that are not domain members), and `build`. The test `templates_match_their_data_files` (`mdm-admx`) fails when a template is out of date, and `cis_templates.rs` also checks that a device holding the enforced values of each Microsoft template passes every enforced rule.

The template files `schema/templates/cis-*.json` are generated: edit the control lists in `schema/templates/cis/` (`windows.mjs`, `linux.mjs`, `android.mjs`; one definition per recommendation holds both its check and its fix) and run `node schema/templates/cis/build.mjs`. CI runs it with `--check`. `server/services/mdm-api/tests/cis_templates.rs` checks that every rule names its recommendation and level, that Level 2 holds every Level 1 rule unchanged, that every remediation is part of a setting of the template, and that a device holding exactly the enforced values passes every enforced rule.

## Services in the Windows templates

The Windows templates turn services off with one `windows.service@1` setting per service (start
type Disabled, stopped, compliant when the service isn't installed), not with registry `Start`
values. A service is stopped as soon as the policy arrives, and a group that needs one of them
(Print Spooler on print servers, Remote Desktop where people connect in) keeps it with a
higher-priority policy carrying the same service. See [Windows service hardening](SERVICE-HARDENING.md).
Policies made from the templates before this change keep their registry values; see
[Upgrading](UPGRADING.md).
