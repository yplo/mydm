# CIS hardening templates

MyDM ships ready-made hardening policies for Windows 11, Windows Server member servers, Ubuntu 24.04 and 26.04 LTS, Rocky Linux 9 and 10, Red Hat Enterprise Linux 9 and AlmaLinux 9, FreeBSD 14, and Android, each at **Level 1** (essential hardening that keeps a device fully usable) and **Level 2** (stricter, for high-security devices; it holds all of Level 1). They follow the recommendations of the CIS Benchmarks, so a device that has one applied can be checked against the benchmark recommendation by recommendation.

> These templates are written by MyDM. They name CIS recommendation numbers so you can look each one up in your own copy of the benchmark, but they don't contain CIS's text and are not produced, certified or endorsed by CIS. For the complete, licensed benchmark content, import your CIS SecureSuite XCCDF/OVAL files on the **Compliance** page.

<!-- toc:begin -->
**Contents**

- [What is in a template](#what-is-in-a-template)
- [Applying a template](#applying-a-template)
- [Things to know](#things-to-know)
- [Microsoft security baselines](#microsoft-security-baselines)
- [NIST SP 800-53 and PCI DSS](#nist-sp-800-53-and-pci-dss)
- [DISA STIG](#disa-stig)
- [Following two standards at once](#following-two-standards-at-once)
- [Compliance by framework](#compliance-by-framework)
- [Tested](#tested)
- [For developers](#for-developers)
- [Services in the Windows templates](#services-in-the-windows-templates)
- [Services in the Linux templates](#services-in-the-linux-templates)
- [FreeBSD templates](#freebsd-templates)
<!-- toc:end -->

## What is in a template

Each desktop template is a normal policy with two kinds of settings:

| Part | What it does |
| --- | --- |
| **Enforcing settings** | Settings MyDM applies and keeps in place, like any other policy setting. Windows: `windows.security_policy@1` (password and lockout policy, user rights, advanced audit policy, security options), `windows.group_policy@1` (Administrative Template values for the computer and for every user, written to Registry.pol as the Group Policy editor does, including the Defender Firewall profiles) and `windows.registry@1` (start type of services Level 1 or 2 turns off). Linux: `linux.sysctl@1` (kernel network and process parameters), `desktop.password@1` (password length, classes, history, lockout and age) and, on workstations, `desktop.screen_lock@1`. FreeBSD: `freebsd.sysctl@1` (kernel parameters), `freebsd.rc_conf@1` (services and `rc.conf`) and `desktop.password@1` (password age). |
| **Compliance profile** | A `desktop.compliance_profile@1` setting in **audit** mode that tests every recommendation in the template once a day and after every policy change, and reports pass or fail per rule on the **Compliance** page and the device page. Each rule names its CIS recommendation number and level. |

Recommendations that MyDM has no setting for yet are **report-only**: the profile tests and reports them, but nothing changes them on the device. Each template's description says how many of its rules are enforced and how many are report-only. On Linux the kernel parameters, password rules and [services](#services-in-the-linux-templates) are enforced and the rest is report-only today (kernel modules, separate partitions, SSH server options, sudo, the firewall, file permissions, audit rules), because MyDM has no setting types that edit those files yet; on Windows almost everything is enforced, apart from site-specific items (renaming the Administrator and Guest accounts, the sign-in message) and the Windows Update items, which MyDM's own update settings manage.

The Android templates are settings (screen lock and passcode, lock-screen features, developer options, USB and safe boot, automatic system updates) that the Android agent enforces and reports one by one, and an `android.compliance_profile@1` setting in audit mode that tests what a phone can tell about itself: the age of its security patch, the screen lock, developer options and USB debugging, verified boot and the bootloader. Level 2 tests the same rules as Level 1, because the items it adds are choices in Google's apps that no agent can read. See [Compliance checks](ANDROID-MANAGEMENT.md#compliance-checks).

| Template | Benchmark (version, profile) | Rules (L1 / L2) |
| --- | --- | --- |
| Windows 11 hardening | CIS Microsoft Windows 11 Enterprise v3.0.0 | 337 / 399 |
| Windows Server hardening (member server) | CIS Microsoft Windows Server 2022 v3.0.0, Member Server; also fits Windows Server 2025 | 291 / 321 |
| Ubuntu 24.04 server / workstation | CIS Ubuntu Linux 24.04 LTS v2.0.0, Server / Workstation | 152 / 192, 149 / 191 |
| Ubuntu 26.04 server / workstation | CIS Ubuntu Linux 26.04 LTS v1.0.0, Server / Workstation | 156 / 193, 150 / 192 |
| RHEL 9 family server / workstation | CIS Red Hat Enterprise Linux 9 v3.0.0, Server / Workstation; the same numbers as Rocky Linux 9 v3.0.0 | 148 / 191, 144 / 188 |
| Rocky Linux 9 server / workstation | CIS Rocky Linux 9 v3.0.0, Server / Workstation | 148 / 191, 144 / 188 |
| Rocky Linux 10 server / workstation | CIS Rocky Linux 10 v1.0.0, Server / Workstation; the CIS RHEL 10 v1.0.1 benchmark has the same numbers | 147 / 191, 143 / 187 |
| FreeBSD 14 | CIS FreeBSD 14 v1.0.1 (it has no server and workstation profiles) | 99 / 157 |
| Android hardening | Device-management items of the CIS Google Android Benchmark 1.6.0 | 9 / 9 |

## Applying a template

1. Open **Policies**, scroll to **Start from a template** and pick the platform tab. The **CIS hardening** group lists the templates with their benchmark, number of settings and number of checks.
   ![The CIS hardening templates on the Policies page](images/console-cis-templates.png)
2. Click **Use template**. MyDM creates a policy, publishes its first version and opens it. Nothing changes on any device until you assign the policy to a group.
3. Read the settings, change what your site needs, and turn off rules that don't apply with **tailoring** in the compliance profile (each with a reason, so auditors see why). The profile's rules are a table in the policy editor: search them, filter by severity, framework or state, untick **On** to turn a rule off, or **Change value** to expect another value (registry, kernel parameter and security policy checks, keeping the rule's comparison); the reason shows under the rule, and the arrow button takes it back to the benchmark. **Edit as JSON** and **Load from a file** stay for anything else. Typical changes:
   - Windows: give *Create symbolic links* to Virtual Machines on Hyper-V hosts; keep Remote Desktop or the Server service on Level 2 machines that need them; write your own sign-in message.
   - Linux: remove the settings of services this group needs, such as `nginx.service` on web servers or `cups.service` on desktops that print (see [Services in the Linux templates](#services-in-the-linux-templates)); on container hosts and routers, remove `net.ipv4.ip_forward` and the `net.ipv4.conf.*.forwarding` values from the kernel parameters setting and turn those rules off; the Level 2 rule for the `overlay` module fails wherever containers run; on Ubuntu Level 2 keep `squashfs` loadable if you use snaps.
   - FreeBSD: see [FreeBSD templates](#freebsd-templates).
4. Assign the policy to a **test group** first. Watch the **Compliance** page: enforced rules turn green after the next sync, report-only rules show what is left to fix by hand.
5. Roll it out to the remaining groups. To undo, unassign the policy: every enforced value goes back to what the device had before.

The compliance profile stays in audit mode. Switching it to **enforce** changes nothing extra on Windows and Linux, because every remediation in it is already a setting of the same policy, and a setting the policy sets always wins over a remediation.

## Things to know

- **Hardening can lock people out.** Windows Level 1 denies network sign-in to local accounts, requires NTLMv2 and SMB signing and blocks AutoPlay; Level 2 also turns off the Print Spooler, Remote Desktop, Remote Registry, WinRM, file sharing, Bluetooth, IPv6, the camera and location. The Linux templates stop services such as web, DNS, file and mail servers; Linux Level 2 also asks for more kernel modules off (USB storage on workstations, squashfs, udf, dccp, sctp). Test before rolling out.
- **Remote management of Windows.** Level 1 blocks inbound connections by default on every firewall profile and, on the **Public** profile, ignores firewall rules created on the PC itself (only policy rules count). If you reach PCs over SSH, WinRM or RDP on a network Windows calls Public, add a firewall rule for it through group policy first, or turn the two Public-profile rules off. It also denies network sign-in to local accounts (*Deny access to this computer from the network*), which blocks SSH and SMB sign-in with a local account: remove *Local account* from that right where you need it. MyDM's own agent connects outwards and isn't affected.
- **Windows user rights are checked exactly.** A user right that has an extra account (an application's service account, Hyper-V's Virtual Machines group) fails its rule; add the account to the setting and tailor the rule.
- **One template per Linux release.** Every Linux device has the platform *Linux*, so nothing stops a Rocky Linux template from reaching an Ubuntu device: keep the releases in separate device groups and give each group the template named after its release.
- **No DISA STIG templates for these releases.** Rocky Linux and Ubuntu 26.04 have CIS benchmarks; MyDM has no STIG-based template for them. Import STIG content (XCCDF/OVAL) on the **Compliance** page where you need it.
- **Ubuntu 26.04 uses sudo-rs.** Its default `sudo` refuses the `logfile` option that the rule *sudo-log-file* looks for (`visudo` calls it an unknown setting). Don't add that line on Ubuntu 26.04 unless you have switched the device to the original sudo (`sudo.ws`, installed beside it); otherwise accept the finding or turn the rule off with tailoring. sudo-rs logs to the system log.
- **Linux checks read the main configuration file.** SSH rules read `/etc/ssh/sshd_config` and sudo rules read `/etc/sudoers`, not their `.d` drop-in directories. Password rules read the files MyDM's password setting writes (`/etc/security/pwquality.conf.d/90-mydm.conf`, `faillock.conf`, `pwhistory.conf`, `login.defs`). The PAM modules must be enabled (`pam-auth-update` on Ubuntu, `authselect` on RHEL); the password setting reports which one is missing.
- **Optional partitions:** CIS puts the mount options of `/home`, `/var`, `/var/tmp`, `/var/log` and `/var/log/audit` in Level 1 "if the partition exists". MyDM's mount check has no "only if mounted" yet, so these option rules are in Level 2, together with the separate-partition rules.
- **Older agents** that don't know a check type report those rules as unsupported, never as failed.
- **Recommendation numbers** follow the benchmark versions in the table above. CIS renumbers between versions; the rule IDs in MyDM are stable names (for example `so-ntlmv2-only`), so a newer benchmark only changes the numbers shown. On 7 Dec 2026 CIS listed 3.0.1 for Rocky Linux 9 and RHEL 9; the templates follow 3.0.0, because what changed in 3.0.1 isn't public.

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


1. Open **Security → Compliance → Import**, section **Import a Microsoft security baseline**, and pick the zip (or a zipped GPO backup folder). Optionally name the release (for example `Windows 11 25H2`); otherwise it comes from the GPO names.
2. Click **Convert**. MyDM reads each GPO's Administrative Template values (`registry.pol`, computer and user), its security template (`GptTmpl.inf`: account policies, user rights, security options, service start types) and its advanced audit policy (`audit.csv`), and shows what it made of them. A baseline zip holds several GPOs (computer, user, Defender, domain controller, member server…): tick the ones you want and convert again. Where two GPOs set the same value, the later one wins, as in Windows.
3. Check the summary: how many settings are tested, enforced and report-only, and the list of items MyDM doesn't set, each with the reason (for example service permissions, Kerberos policy that only applies to domain controllers, registry values of a binary type). Nothing is dropped silently.
4. Click **Create a policy from this baseline**. As with a template, MyDM publishes the policy's first version unassigned; read it, tailor rules, assign it to a test group, then roll it out.

The policy holds `windows.group_policy@1` (computer values, and user values applied for every user), `windows.security_policy@1`, and a `desktop.compliance_profile@1` in audit mode whose rules cite the baseline release and setting (framework `ms_security_baseline`). Service start types are checked but not changed (setting one on a service that isn't installed would create a stray key); add them to a `windows.registry@1` setting where you want them enforced. Per-user values are enforced for every user but can't be tested per user, so they have no rule.

From the command line: `mydmctl compliance import-baseline <zip> [--gpo NAME]… [--release R] [--out template.json] [--create-policy]` (`docs/ADMIN-CLI.md`).

If a group has both a CIS template and a Microsoft baseline, settings the two set differently follow the policies' priority, as for any two policies, whichever is stricter. To get the stricter value of both, merge the two into one policy first: [Following two standards at once](#following-two-standards-at-once).

## NIST SP 800-53 and PCI DSS

Templates for **NIST SP 800-53 Rev. 5** (the Moderate baseline) and **PCI DSS 4.0** (4.0.1 has the same requirement numbers) are in groups of their own under **Start from a template**. They have the same parts as the CIS templates, and every rule names the controls it serves, so results show under that framework in **By framework**.

| Template | For | Checks: NIST | Checks: PCI DSS |
| --- | --- | --- | --- |
| `…-windows11` | Windows 11 PCs | 277 | 257 |
| `…-windows-server` | Windows Server 2022 and 2025 member servers | 249 | 231 |
| `…-ubuntu-server`, `…-ubuntu-workstation` | Ubuntu 24.04 | 161 each | 158 each |
| `…-rhel9-server`, `…-rhel9-workstation` | RHEL 9, Rocky Linux 9, AlmaLinux 9 | 160, 158 | 157, 155 |
| `…-freebsd14` | FreeBSD 14, also usable on 15 | 136 | 133 |
| `…-android` | Fully managed Android devices | 12 | 10 |

The names start with `nist-800-53r5` or `pci-dss-4`.

- **They cover only what a device can meet by its settings.** Most of either standard is about people, networks and records. A device that passes every rule meets the device's share of the controls listed, and the templates don't make an organization compliant. They are written by MyDM and not produced, certified or endorsed by NIST or the PCI Security Standards Council. Have your assessor confirm which controls a rule counts towards.
- **Where the numbers come from.** The mapping is MyDM's own. Its numbers were checked on 7 Dec 2026 against NIST's published Moderate baseline and the PCI DSS 4.0 requirement list of the ComplianceAsCode project, and its meaning against the NIST references in DISA's Windows 11 STIG and in ComplianceAsCode's Linux rules where those cover the same setting. It is not a copy of them: some rules name a different control that fits the setting.
- **Values.** PCI DSS names its own: 12 characters, the last 4 passwords not reused, changed every 90 days, lockout after at most 10 attempts for 30 minutes, lock after 15 minutes idle. NIST leaves most values to the organization, so those templates use the CIS ones. Change them where your policy says otherwise.
- **The 90-day change** (8.3.9) applies only where a password is the only factor. Raise it where people sign in with a second factor.
- **Letters and digits** (8.3.6): Windows and Linux ask for three kinds of characters, which a password without a digit can also meet.
- **Android** has no timed lockout, so the PCI DSS template wipes the device after 10 failed attempts.
- **Not in the desktop templates:** disk encryption and the Linux firewall. Add them as their own policies ([Disk encryption](WINDOWS-LINUX.md), `desktop.firewall@1`), since both need choices about your site.
- **Servers with a role** (web, DNS, file, mail) need changes first: the Linux templates turn such services off, and the workstation templates turn printing (CUPS) off ([Services in the Linux templates](#services-in-the-linux-templates)).

## DISA STIG

Templates that follow the **Security Technical Implementation Guides (STIGs)** of the US Defense Information Systems Agency are in the group **DISA STIG** under **Start from a template**. Every rule names its STIG ID (such as `WN11-CC-000038`), and its severity high, medium or low is DISA's category I, II or III.

| Template | For | Follows | Checks | Enforced | STIG rules covered |
| --- | --- | --- | --- | --- | --- |
| `stig-windows11` | Windows 11 Enterprise | Windows 11 STIG V2R9 (10 Aug 2026) | 204 | 191 | 215 of 257 |
| `stig-rhel9` | RHEL 9, Rocky Linux 9, AlmaLinux 9 | RHEL 9 STIG V2R10 (30 Sep 2026) | 329 | 36 | 304 of 445 |
| `stig-rhel10` | RHEL 10, Rocky Linux 10, AlmaLinux 10 | RHEL 10 STIG V1R3 (30 Sep 2026) | 325 | 36 | 295 of 435 |

DISA has no STIG for Rocky Linux; the templates for it are the RHEL ones, which are the closest match. An assessor may not accept them for Rocky.

- **Try it on a test group first.** The values are strict: three failed sign-ins lock an account, standard users can't elevate, only Administrators and Remote Desktop Users may connect to a Windows PC over the network, and local accounts can't.
- **Hard to undo on Windows:** Credential Guard is turned on with a UEFI lock. Dropping the policy puts the registry value back, but turning Credential Guard off then needs someone at the PC. Change the value before you assign the policy if you don't want the lock.
- **Windows changes people notice:** FIPS mode (some older programs stop working), memory integrity (some old drivers stop loading), no Secondary Logon service (*Run as different user*) and no Copilot app.
- **Linux is mostly tested, not changed.** MyDM sets kernel and network parameters, password length and password age, and keeps auditd on where it is installed. Audit rules, PAM, SSH, mounts, packages and other services are report-only. DISA wants locked accounts to stay locked until an administrator unlocks them, which the password setting can't do, so lockout is report-only too.
- **SSH on Linux:** put DISA's options in `/etc/ssh/sshd_config.d/10-stig.conf`. The checks read that file, and it is read before Red Hat's own `50-redhat.conf`.
- **IP forwarding is turned off** on Linux, which breaks container hosts and routers. Remove those values there.
- **Not covered:** rules that need a person's judgement (who may be an administrator, approved software), DoD certificates and banner text, GNOME, smart cards, AIDE rules, remote logging and scans of the whole disk. Disk encryption and antivirus have their own policies.
- The templates are written by MyDM with titles in its own words, and are not produced, certified or endorsed by DISA. Passing every check doesn't make a system compliant. For DISA's own content, import its SCAP benchmark on the **Compliance** page.

## Following two standards at once

1. On the Policies page click **Compare** on one template and pick the other one on the right.
2. Under **Start from** choose **Everything, stricter wins**. MyDM compares value by value, also when the two call their settings by different IDs: CIS and PCI DSS together give 14 characters and 24 remembered passwords (CIS), a change every 90 days and a 30-minute lockout (PCI DSS).
3. Where neither value is clearly stricter, the row asks. The left value is used until you choose.
   ![CIS and the Microsoft baseline merged, the stricter value of each](images/console-policy-merge-strict.png)
4. Save it as a new policy. Both compliance profiles are kept, so the device is still tested against each standard.

For a third standard, compare the saved policy with the next template. How "stricter" is decided: [Compare and merge](WEB-ADMIN.md#compare-and-merge).

## Compliance by framework

**Security → Compliance → By framework**, shows each framework and release the fleet's compliance profiles cite (Microsoft security baseline, CIS, PCI DSS, NIST, DISA STIG and others): devices passing (none of that framework's controls failing), devices failing, devices **not reporting** (in a group with such a profile but no result yet, for example an agent too old to test profiles; never counted as failing) and the controls failing. Click a row for the controls failing most, with the expected value and the number of devices; **Export for review** saves every control with its devices failing and passing as an .xlsx workbook (one sheet per framework) or CSV for auditors. `mydmctl compliance frameworks [framework] [--device ID]` shows the same, and per device the expected and found value of each control.

**Signed evidence reports.** **Security → Compliance → Evidence** (optionally one device group, framework or profile) downloads a zip for auditors: `results.csv` with each device's latest result of every rule and the framework controls it serves, `report.pdf` (the same for people: totals, a line per device and every rule that failed), `evidence.json` (the server's signed statement of both files' SHA-256, with the key manifests) and a README. Auditors check it on their own computer, without signing in: `mydmctl compliance verify-evidence report.zip --root <kid>:<public key>`. Give them the trust root public key yourself (the tab shows the command with your active roots), not with the report; a changed, missing or added file fails the check. Every report is in the audit log (`compliance.evidence`). `mydmctl compliance evidence -f report.zip` makes one from the command line.

## Tested

On the lab VMs (1 Dec 2026), with a second agent beside the VM's own: Windows 11 25H2 Level 1 and Level 2 passed every enforced rule (315 and 372) and put every value back when the policy was dropped; Ubuntu 24.04 server Level 1 passed all 33 enforced rules. On a stock Ubuntu cloud image the report-only rules show what is left to do by hand: no separate `/tmp`, `libpam-pwquality` not installed (so the password setting also reports that PAM doesn't use the rules yet), SSH options not set explicitly in `sshd_config`, cron permissions, apport enabled, AIDE not installed. On an Android 15 emulator (API 35, `android/scripts/cis-emulator-test.sh`) both Android templates applied every setting: screen timeout, safe boot, USB file transfer and, at Level 2, external media, extra users and NFC beam restrictions; the passcode setting stays *pending* until the user sets a passcode that meets the rules (a 6-digit PIN at Level 1, 8 digits at Level 2, with no runs like 1357) and turns compliant once they do; dropping the policy lifts the restrictions. The templates also turn off USB debugging, which ends any adb session to the device (the lab script leaves that one restriction out). Windows Server 2025 (Standard, Desktop Experience, not domain-joined) passed every enforced rule of the member-server templates (280 at Level 1, 310 at Level 2) and put every value back when the policy was dropped. Windows Server 2022 passed all but one (279 and 309): *the built-in Administrator can be locked out* stays failed, because Server 2022 doesn't report that setting at all; the rule is kept, so on Server 2022 either accept that failure or turn the rule off with tailoring.

The Linux templates for the current benchmarks were run again on lab VMs (8 and 9 Dec 2026, `server/deploy/lab-linux-cis-test.py`, a second agent against a branch test server): Ubuntu 24.04.4, Ubuntu 26.04.1, Rocky Linux 9.9 and Rocky Linux 10.3, server and workstation at Level 1 and Level 2 each, and the RHEL 9 server template at Level 2 on the Rocky Linux 9 VM. In every run all enforced rules passed, SSH kept working, and the sampled kernel parameters and password files went back when the policy was dropped. The workstation templates' screen lock applied on the Ubuntu 24.04 VM, which has GNOME, and reported *unsupported* on the other three, which have no desktop. The password setting reports *failed* on all four until the PAM modules it names are enabled. Red Hat Enterprise Linux and AlmaLinux themselves haven't been run.

Microsoft security baseline templates (4 Dec 2026, `server/deploy/lab-win-cis-test.py --template ms-baseline-windows11`, second agent against a branch test server): on Windows 11 25H2 (not domain-joined) all 271 enforced settings of `ms-baseline-windows11` passed, and every value came back when the policy was dropped (16/16). The lab turns off three rules so SSH keeps working (network sign-in for local accounts, local firewall rules on the Public profile). The four report-only rules failing were the Xbox services' start types, which the baseline then only checked; since 1 Jan 2027 it also turns those services off with `windows.service@1` settings (not run in the lab yet). Remove those settings, and turn their rules off, for a group that plays games. On Windows Server 2025 Standard (Desktop Experience, not domain-joined) all 222 enforced settings of `ms-baseline-windows-server-member` passed and every value came back (16/16). The domain controller template hasn't been run on a lab machine (it needs a domain). An imported SCT zip goes through the same converter as these templates, so it sets and checks the same values.

The service settings of the Linux templates were run on 19 Dec 2026 (same script, with nginx installed and running first). Ubuntu 24.04.4: CIS server and workstation Level 2 and NIST SP 800-53 server. Rocky Linux 9.9: CIS server Level 1 and 2, CIS workstation Level 2 and the PCI DSS RHEL 9 server template. In each run (18/18) every enforced rule and every service rule with a setting passed, except auditd on Ubuntu, which wasn't installed there. nginx, and Apport on Ubuntu, were turned off, the cron daemon (CIS) and auditd (Rocky) stayed on, SSH kept working, and every service was as before when the policy was dropped.

The other NIST and PCI DSS templates and the DISA STIG templates have not been run on a lab device yet. The tests below check them against a simulated device that holds the enforced values. The STIG rules were compared one by one with DISA's published rules on 7 Dec 2026.

## For developers

The NIST and PCI DSS templates are generated from the CIS control lists: `schema/templates/frameworks/map.mjs` says which controls each rule serves, `node schema/templates/frameworks/build.mjs` writes `nist-800-53r5-*.json` and `pci-dss-4-*.json` (CI runs it with `--check`). A new CIS control needs a line in the map, or it is left out of both.

The same command writes the DISA STIG templates `stig-*.json`. `stig-rules.mjs` lists every rule ID and severity of the STIG releases followed, and `stig.mjs` says which CIS control serves which STIG rule, the values DISA names, and the rules only DISA has (their ids start with `stig-`). The build stops on an ID the release doesn't have or a map line without its control. For a new release, update the list, read DISA's revision history for changed values, and build.

The Microsoft baseline templates `schema/templates/ms-baseline-*.json` are generated too, by the same code as the import: `schema/templates/msbaseline/*.json` holds what each GPO of a baseline sets in readable form (registry values, security template and audit lines), and `cargo run -p mdm-admx --example msbaseline -- build` runs `mdm_admx::gpo::convert` over it, so a template is exactly what importing that SCT release gives. To follow a new release, download it and run `cargo run -p mdm-admx --example msbaseline -- list <zip>`, then `extract <zip> schema/templates/msbaseline/<name>.json --id … --name … --release … --source … --gpo …` (the command line of each current file is in its `source` and `gpos`; `--delta` adds Microsoft's change for PCs that are not domain members), and `build`. The test `templates_match_their_data_files` (`mdm-admx`) fails when a template is out of date, and `cis_templates.rs` also checks that a device holding the enforced values of each Microsoft template passes every enforced rule.

The template files `schema/templates/cis-*.json` are generated: edit the control lists in `schema/templates/cis/` (`windows.mjs`, `linux.mjs`, `freebsd.mjs`, `android.mjs`; one definition per recommendation holds both its check and its fix) and run `node schema/templates/cis/build.mjs`. CI runs it with `--check`. `server/services/mdm-api/tests/cis_templates.rs` checks that every rule names its recommendation and level, that Level 2 holds every Level 1 rule unchanged, that every remediation is part of a setting of the template, and that a device holding exactly the enforced values passes every enforced rule.

## Services in the Windows templates

The Windows templates turn services off with one `windows.service@1` setting per service (start
type Disabled, stopped, compliant when the service isn't installed), not with registry `Start`
values. A service is stopped as soon as the policy arrives, and a group that needs one of them
(Print Spooler on print servers, Remote Desktop where people connect in) keeps it with a
higher-priority policy carrying the same service. See [Windows service hardening](SERVICE-HARDENING.md).
Policies made from the templates before this change keep their registry values; see
[Upgrading](UPGRADING.md).

## Services in the Linux templates

The Linux templates carry one [`linux.systemd_unit@1`](SERVICE-HARDENING.md#linux-services) setting
per service, named after its systemd unit:

- **Turned off and stopped** where installed: the services the benchmark doesn't want, such as Avahi,
  autofs, DHCP, DNS, FTP, IMAP, NFS, rpcbind, rsync, Samba, SNMP, squid, Apache and nginx, with the
  sockets that start them. Printing (CUPS) is among them in the server templates, the Level 2
  workstation templates, and the NIST and PCI DSS workstation templates.
- **Kept on** where installed: the cron daemon (CIS) and auditd (CIS Level 2, NIST, PCI DSS and DISA
  STIG). MyDM doesn't install them; the rule fails until you do.
- **Only tested:** `ufw` and `firewalld`, because turning a firewall on without rules for your site
  can cut off remote access. Use `desktop.firewall@1` for the firewall.

A service stops as soon as the policy arrives. **Before you assign the policy to servers with a
role,** remove the settings of the services they need and turn those rules off by tailoring, or keep a
service with a higher-priority policy carrying the same unit set to **On** and **Running**. Services
that aren't installed count as compliant. Dropping the policy puts each service back as it was.

Policies made from these templates before this change keep testing services without changing them;
see [Upgrading](UPGRADING.md).

## FreeBSD templates

`cis-freebsd14-l1` and `cis-freebsd14-l2` follow the CIS FreeBSD 14 Benchmark v1.0.1. `nist-800-53r5-freebsd14`
and `pci-dss-4-freebsd14` use the same rules. CIS has no benchmark for FreeBSD 15, and DISA has no
STIG for FreeBSD. The templates also work on FreeBSD 15, with the numbers of the FreeBSD 14
benchmark. Simpler policies for FreeBSD are in [FreeBSD devices](FREEBSD.md#ready-made-policies).

**What they change**

- Kernel parameters: no forwarding, redirects or source routing, SYN cookies and address space
  randomization on.
- Services turned off and stopped: autofs, FTP, Dovecot, Cyrus, NFS server, NIS server, rpcbind, SNMP,
  squid, and saving crash dumps. Kept on: `ntpd` and `syslogd`, and from Level 2 `auditd`. NIST and
  PCI DSS keep `auditd` on too.
- Passwords expire after 365 days (PCI DSS: 90 days).

Everything else is only tested: partitions, SSH, sudo, PAM, file permissions, logging and audit classes.

**Change before you assign one**

- **Routers, VPN gateways, and jail or bhyve hosts that route:** remove `net.inet.ip.forwarding` and
  `net.inet6.ip6.forwarding` from the kernel parameters and turn those rules off.
- **Addresses from IPv6 router advertisements:** remove `net.inet6.ip6.accept_rtadv` and turn its rule off
  if your devices get their IPv6 address that way.
- **NFS, NIS, FTP, mail, SNMP or proxy servers:** remove the service under **Services** and, for NFS and
  NIS, also the variable `nfs_server_enable` or `nis_server_enable`.
- **chrony instead of ntpd:** remove `ntpd` and turn off `svc-ntpd`.

**Rules that fail on a normal FreeBSD**

- `svc-ipfw`: CIS asks for the ipfw firewall. MyDM's firewall setting uses pf, so turn the rule off
  where you use pf.
- `kmod-zfs` and `kmod-msdosfs`: systems that start from ZFS or mount their EFI partition need these
  modules.
- `uid0-root-only`: FreeBSD ships `toor`, a second account with UID 0. Remove it (`pw userdel toor`)
  or accept the finding.
- SSH rules look for the option written in `/etc/ssh/sshd_config`, even where FreeBSD's default is the
  same value.

**Not covered:** scans of the whole disk, checks across account files, rules a person must judge, and
account lockout and password history, which FreeBSD's base system doesn't have.
