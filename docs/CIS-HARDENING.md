# CIS hardening templates

MyDM ships ready-made hardening policies for Windows 11, Windows Server member servers, Ubuntu 24.04, the Red Hat Enterprise Linux 9 family (RHEL, Rocky Linux, AlmaLinux) and Android, each at **Level 1** (essential hardening that keeps a device fully usable) and **Level 2** (stricter, for high-security devices; it holds all of Level 1). They follow the recommendations of the CIS Benchmarks, so a device that has one applied can be checked against the benchmark recommendation by recommendation.

> These templates are written by MyDM. They name CIS recommendation numbers so you can look each one up in your own copy of the benchmark, but they don't contain CIS's text and are not produced, certified or endorsed by CIS. For the complete, licensed benchmark content, import your CIS SecureSuite XCCDF/OVAL files on the **Compliance** page.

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
3. Read the settings, change what your site needs, and turn off rules that don't apply with **tailoring** in the compliance profile (each with a reason, so auditors see why). Typical changes:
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

## Tested

On the lab VMs (1 Dec 2026), with a second agent beside the VM's own: Windows 11 25H2 Level 1 and Level 2 passed every enforced rule (315 and 372) and put every value back when the policy was dropped; Ubuntu 24.04 server Level 1 passed all 33 enforced rules. On a stock Ubuntu cloud image the report-only rules show what is left to do by hand: no separate `/tmp`, `libpam-pwquality` not installed (so the password setting also reports that PAM doesn't use the rules yet), SSH options not set explicitly in `sshd_config`, cron permissions, apport enabled, AIDE not installed. On an Android 15 emulator (API 35, `android/scripts/cis-emulator-test.sh`) both Android templates applied every setting: screen timeout, safe boot, USB file transfer and, at Level 2, external media, extra users and NFC beam restrictions; the passcode setting stays *pending* until the user sets a passcode that meets the rules (a 6-digit PIN at Level 1, 8 digits at Level 2, with no runs like 1357) and turns compliant once they do; dropping the policy lifts the restrictions. The templates also turn off USB debugging, which ends any adb session to the device (the lab script leaves that one restriction out). Windows Server 2025 (Standard, Desktop Experience, not domain-joined) passed every enforced rule of the member-server templates (280 at Level 1, 310 at Level 2) and put every value back when the policy was dropped. Windows Server 2022 passed all but one (279 and 309): *the built-in Administrator can be locked out* stays failed, because Server 2022 doesn't report that setting at all; the rule is kept, so on Server 2022 either accept that failure or turn the rule off with tailoring. RHEL 9 hasn't been run on a lab machine yet.

## For developers

The template files `schema/templates/cis-*.json` are generated: edit the control lists in `schema/templates/cis/` (`windows.mjs`, `linux.mjs`, `android.mjs`; one definition per recommendation holds both its check and its fix) and run `node schema/templates/cis/build.mjs`. CI runs it with `--check`. `server/services/mdm-api/tests/cis_templates.rs` checks that every rule names its recommendation and level, that Level 2 holds every Level 1 rule unchanged, that every remediation is part of a setting of the template, and that a device holding exactly the enforced values passes every enforced rule.
