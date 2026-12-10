// SPDX-FileCopyrightText: 2026 MyDM contributors <https://github.com/yplo/mydm>
// SPDX-License-Identifier: LGPL-3.0-only
// Additional terms apply under GPL-3.0 section 7(b) (attribution); see NOTICE.
// What the DISA STIG templates (schema/templates/stig-*.json) hold: which STIG rules each CIS control
// covers (its check and fix reused as they are), where DISA names another value than CIS, and the
// rules only the STIG has. build.mjs makes the templates from it. The rule IDs come from
// stig-rules.mjs; titles are MyDM's own words, never DISA's text.
//
// A rule is listed only when its check tests what DISA asks for. Left out: what needs a scan of the
// whole disk, a person's judgement or documents, DoD certificates and smart cards, GNOME (its rules
// apply only where GNOME is installed, which a check can't ask), and audit rules for long lists of
// system calls (a check can't ask for several calls in any order).

import { control } from "../cis/lib.mjs";
import { STIGS } from "./stig-rules.mjs";

const SP = "windows.security_policy@1";
const GP = "windows.group_policy@1";
const SYSCTL = "linux.sysctl@1";
const PASSWORD = "desktop.password@1";

const eq = (value) => ({ op: "equals", value });
const oneOf = (...values) => ({ op: "one_of", values });
const atLeast = (value) => ({ op: "at_least", value });

// --- Windows 11 ---------------------------------------------------------------------------------

/** CIS control (the Windows 11 column) -> STIG rules, without `WN11-`. */
const WINDOWS_MAP = `
at-sehop 00-000150
at-smb1-server 00-000165 00-000160
at-smb1-client 00-000170 00-000160
at-consumer-msa 00-000126
fw-domain-on 00-000135
fw-private-on 00-000135
fw-public-on 00-000135
lockout-duration AC-000005
lockout-threshold AC-000010
lockout-reset AC-000015
password-history AC-000020
password-max-age AC-000025
password-min-age AC-000030
password-length AC-000035
password-complexity AC-000040
password-no-reversible AC-000045
audit-credential-validation AU-000005 AU-000010
audit-security-group-mgmt AU-000030
audit-user-account-mgmt AU-000035 AU-000040
audit-pnp AU-000045
audit-process-creation AU-000050 AU-000585
audit-account-lockout AU-000054
audit-group-membership AU-000060
audit-logoff AU-000065
audit-logon AU-000070 AU-000075
audit-special-logon AU-000080
audit-file-share AU-000081 AU-000082
audit-other-object AU-000083 AU-000084
audit-removable-storage AU-000085 AU-000090
audit-policy-change AU-000100
audit-authn-policy-change AU-000105
audit-authz-policy-change AU-000107
audit-sensitive-privilege AU-000110 AU-000115 AU-000587 AU-000588
audit-ipsec-driver AU-000120
audit-other-system AU-000130 AU-000135
audit-security-state AU-000140
audit-security-extension AU-000150
audit-system-integrity AU-000155 AU-000160
audit-other-policy-change AU-000555
audit-other-logon AU-000560 AU-000565
audit-detailed-file-share AU-000570
audit-firewall-rule-change AU-000575 AU-000580
at-log-application-size AU-000500
at-log-security-size AU-000505
at-log-system-size AU-000510
at-lock-camera CC-000005
at-lock-slideshow CC-000010
mss-ipv6-source-routing CC-000020
mss-ipv4-source-routing CC-000025
mss-icmp-redirect CC-000030
mss-name-release CC-000035
at-uac-remote-local CC-000037
at-wdigest CC-000038
at-insecure-guest CC-000040
at-ics CC-000044
at-hardened-netlogon CC-000050
at-hardened-sysvol CC-000050
at-min-connections CC-000055
at-block-nondomain CC-000060
at-process-cmdline CC-000066
at-protected-creds CC-000068
at-early-launch CC-000085
at-registry-policy-reapply CC-000090
at-print-driver-http CC-000100
at-web-wizards CC-000105
at-http-printing CC-000110
at-network-ui CC-000120
at-enum-local CC-000130
at-wake-password-battery CC-000145
at-wake-password-plugged CC-000150
at-solicited-assistance CC-000155
at-rpc-unauth-clients CC-000165
at-msa-optional CC-000170
at-autoplay-nonvolume CC-000180
at-autorun CC-000185
at-autoplay-off CC-000190
at-face-anti-spoofing CC-000195
at-enum-admins CC-000200
at-telemetry CC-000205
at-delivery-optimization CC-000206
at-smartscreen CC-000210
at-smartscreen-block CC-000210
at-explorer-dep CC-000215
at-explorer-heap CC-000220
at-shell-protocol CC-000225
at-game-dvr CC-000252
at-rdp-no-saved-passwords CC-000270
at-rdp-no-drives CC-000275
at-rdp-prompt-password CC-000280
at-rdp-secure-rpc CC-000285
at-rdp-encryption CC-000290
at-feed-enclosures CC-000295
at-index-encrypted CC-000305
at-installer-user-control CC-000310
at-installer-elevated CC-000315
at-installer-scripts CC-000320
at-auto-restart-signon CC-000325
at-ps-script-block-logging CC-000326
at-ps-transcription CC-000327
at-winrm-client-basic CC-000330
at-winrm-client-unencrypted CC-000335
at-winrm-service-basic CC-000345
at-winrm-service-unencrypted CC-000350
at-winrm-runas CC-000355
at-winrm-client-digest CC-000360
at-convenience-pin CC-000370
at-ink-above-lock CC-000385
user-spotlight-third-party CC-000390
so-guest-off SO-000010
so-blank-passwords SO-000015
so-rename-admin SO-000020
so-rename-guest SO-000025
so-audit-subcategories SO-000030
so-secure-channel-always SO-000035
so-secure-channel-seal SO-000040
so-secure-channel-sign SO-000045
so-machine-password-change SO-000050
so-machine-password-age SO-000055
so-strong-session-key SO-000060
so-inactivity-lock SO-000070
so-logon-text SO-000075
so-logon-title SO-000080
so-cached-logons SO-000085
so-smartcard-removal SO-000095
so-smb-client-sign-always SO-000100
so-smb-client-plaintext SO-000110
so-smb-server-sign-always SO-000120
so-anonymous-sid SO-000140
so-anonymous-sam SO-000145
so-anonymous-shares SO-000150
so-everyone-anonymous SO-000160
so-null-session-access SO-000165
so-remote-sam SO-000167
so-null-fallback SO-000180
so-pku2u SO-000185
so-kerberos-types SO-000190
so-no-lm-hash SO-000195
so-ntlmv2-only SO-000205
so-ldap-signing SO-000210
so-ntlm-client-sec SO-000215
so-ntlm-server-sec SO-000220
so-strong-object-permissions SO-000240
so-uac-builtin-admin SO-000245
so-uac-admin-prompt SO-000250
so-uac-user-prompt SO-000255
so-uac-installer-detection SO-000260
so-uac-secure-uia SO-000265
so-uac-on SO-000270
so-uac-virtualize SO-000275
user-lock-toasts UC-000015
user-zone-info UC-000020
ur-credman UR-000005
ur-network-logon UR-000010
ur-tcb UR-000015
ur-local-logon UR-000025
ur-backup UR-000030
ur-systemtime UR-000035
ur-pagefile UR-000040
ur-token UR-000045
ur-global-objects UR-000050
ur-permanent-objects UR-000055
ur-symlinks UR-000060
ur-debug UR-000065
ur-deny-network UR-000070
ur-deny-local UR-000085
ur-deny-rdp UR-000090
ur-delegation UR-000095
ur-remote-shutdown UR-000100
ur-impersonate UR-000110
ur-drivers UR-000120
ur-lock-memory UR-000125
ur-security-log UR-000130
ur-firmware UR-000140
ur-volume UR-000145
ur-profile-process UR-000150
ur-restore UR-000160
ur-take-ownership UR-000165
`;

const account = (key, expect, value) => ({ check: { type: "security_policy", section: "System Access", key, expect }, fix: { type: SP, value: { account: { [key]: value } } } });
/** A "deny" right: these SIDs at least, so a site can add its own domain groups. */
const deny = (right, sids) => {
  const one = (s) => `${s}(,|$)`;
  const pattern = sids.length === 1 ? one(sids[0]) : `(${one(sids[0])}.*${one(sids[1])}|${one(sids[1])}.*${one(sids[0])})`;
  return { type: "security_policy", section: "Privilege Rights", key: right, expect: { op: "matches", pattern } };
};
const GUESTS = "S-1-5-32-546";
const LOCAL_ACCOUNT = "S-1-5-113";
const WINLOGON = "Software\\Microsoft\\Windows NT\\CurrentVersion\\Winlogon";
const option = (key, name, type, data) => ({ type: SP, value: { security_options: [{ key, name, type, data }] } });
const registry = (key, value_name, expect) => ({ type: "registry", hive: "HKLM", key, value_name, expect });

/** Where DISA names another value than CIS: these fields replace the CIS control's. */
const WINDOWS_VALUES = {
  "lockout-threshold": { title: "Accounts lock after 1 to 3 failed sign-ins", ...account("LockoutBadCount", { op: "between", min: 1, max: 3 }, 3) },
  "password-max-age": { title: "Passwords expire after at most 60 days", ...account("MaximumPasswordAge", { op: "between", min: 1, max: 60 }, 60) },
  "audit-process-creation": (c) => ({
    title: "Audit process creation (success and failure)",
    check: { ...c.check, expect: { success: true, failure: true } },
    fix: { ...c.fix, value: { audit: [{ ...c.fix.value.audit[0], audit: "success_and_failure" }] } },
  }),
  "at-log-security-size": (c) => ({
    title: "The Security log holds at least 5,120,000 KB (about 5 GB; DISA's size for a week of records)",
    check: { ...c.check, expect: atLeast(5120000) },
    fix: { ...c.fix, value: { values: [{ ...c.fix.value.values[0], data: 5120000 }] } },
  }),
  "at-ink-above-lock": (c) => ({ check: { ...c.check, expect: eq(1) } }),
  "so-logon-text": { title: "A sign-in message text is set (the check doesn't compare it with the DoD banner)" },
  "so-logon-title": { title: "A sign-in message title is set (the check doesn't compare it with DISA's titles)" },
  "so-cached-logons": {
    title: "At most 10 sign-ins are cached for when no domain controller is reachable",
    check: registry(WINLOGON, "CachedLogonsCount", { op: "at_most", value: 10 }),
    fix: option(WINLOGON, "CachedLogonsCount", "string", "10"),
  },
  "so-smartcard-removal": { title: "Removing the smart card locks the PC or signs out", check: registry(WINLOGON, "ScRemoveOption", oneOf("1", "2")) },
  "so-uac-admin-prompt": (c) => ({ check: { ...c.check, expect: eq(2) } }),
  "ur-deny-network": { title: "Guests and local accounts can't connect over the network (on domain PCs add Enterprise Admins and Domain Admins)", check: deny("SeDenyNetworkLogonRight", [GUESTS, LOCAL_ACCOUNT]) },
  "ur-deny-local": { title: "Guests can't sign in locally (on domain PCs add Enterprise Admins and Domain Admins)", check: deny("SeDenyInteractiveLogonRight", [GUESTS]) },
  "ur-deny-rdp": { title: "Guests and local accounts can't sign in through Remote Desktop (on domain PCs add Enterprise Admins and Domain Admins)", check: deny("SeDenyRemoteInteractiveLogonRight", [GUESTS, LOCAL_ACCOUNT]) },
};

/** A rule only the STIG has; `ids` as in the maps. */
const own = (ids, id, title, check, fix = null) => ({ ids, control: control(id, {}, title, check, fix) });
const gp = (ids, id, title, key, name, data, expect = eq(data), type = "dword") => own(ids, id, title, registry(key, name, expect), { type: GP, value: { values: [{ key, name, type, data }] } });
const audit = (ids, id, title, guid, success, failure) =>
  own(
    ids,
    id,
    title,
    { type: "audit_policy", subcategory: `{${guid.toUpperCase()}}`, expect: { success: success || null, failure: failure || null } },
    { type: SP, value: { audit: [{ subcategory: guid, audit: success ? "success_and_failure" : "failure" }] } },
  );

const PW = "SOFTWARE\\Policies\\Microsoft\\Windows";
const FIPS_KEY = "System\\CurrentControlSet\\Control\\Lsa\\FIPSAlgorithmPolicy";
const FVE = "SOFTWARE\\Policies\\Microsoft\\FVE";

const WINDOWS_OWN = [
  audit("AU-000583", "stig-audit-handle-manipulation", "Audit handle manipulation (failure)", "0cce9223-69ae-11d9-bed3-505054503030", false, true),
  audit("AU-000586 AU-000589", "stig-audit-registry", "Audit registry access (success and failure)", "0cce921e-69ae-11d9-bed3-505054503030", true, true),
  ...["bat", "cmd", "exe", "msc"].map((x) =>
    gp("CC-000039", `stig-run-as-user-${x}`, `"Run as different user" isn't offered for .${x} files`, `SOFTWARE\\Classes\\${x}file\\shell\\runasuser`, "SuppressionPolicy", 4096),
  ),
  gp("CC-000052", "stig-ecc-curves", "TLS prefers the NIST P-384 and P-256 curves", "SOFTWARE\\Policies\\Microsoft\\Cryptography\\Configuration\\SSL\\00010002", "EccCurves", ["NistP384", "NistP256"], { op: "set_equals", values: ["NistP384", "NistP256"] }, "multi_string"),
  gp("CC-000070", "stig-vbs", "Virtualization-based security is on", `${PW}\\DeviceGuard`, "EnableVirtualizationBasedSecurity", 1),
  gp("CC-000070", "stig-vbs-secure-boot", "Virtualization-based security needs Secure Boot", `${PW}\\DeviceGuard`, "RequirePlatformSecurityFeatures", 1, oneOf(1, 3)),
  gp("CC-000075", "stig-credential-guard", "Credential Guard is on with a UEFI lock", `${PW}\\DeviceGuard`, "LsaCfgFlags", 1),
  gp("CC-000080", "stig-hvci", "Memory integrity (virtualization-based code integrity) is on", `${PW}\\DeviceGuard`, "HypervisorEnforcedCodeIntegrity", 1, oneOf(1, 2)),
  gp("CC-000115", "stig-device-pkinit", "The PC signs in to the domain with its certificate where it can", "SOFTWARE\\Microsoft\\Windows\\CurrentVersion\\Policies\\System\\Kerberos\\Parameters", "DevicePKInitEnabled", 1),
  gp("CC-000175", "stig-app-inventory", "The Application Compatibility inventory isn't collected", `${PW}\\AppCompat`, "DisableInventory", 1),
  gp("CC-000255", "stig-hello-tpm", "Windows Hello for Business needs a TPM", "SOFTWARE\\Policies\\Microsoft\\PassportForWork", "RequireSecurityDevice", 1),
  gp("CC-000260", "stig-hello-pin-length", "Windows Hello PINs have at least 6 digits", "SOFTWARE\\Policies\\Microsoft\\PassportForWork\\PINComplexity", "MinimumPINLength", 6, atLeast(6)),
  gp("CC-000300", "stig-feeds-basic-auth", "RSS feeds never send a password over HTTP", "SOFTWARE\\Policies\\Microsoft\\Internet Explorer\\Feeds", "AllowBasicAuthInClear", 0),
  gp("CC-000365", "stig-voice-activation", "Apps can't be started by voice", `${PW}\\AppPrivacy`, "LetAppsActivateWithVoice", 2),
  gp("CC-000391", "stig-ie-off", "Internet Explorer 11 is off as a browser of its own", "SOFTWARE\\Policies\\Microsoft\\Internet Explorer\\Main", "NotifyDisableIEOptions", 0),
  gp("EP-000310", "stig-kernel-dma", "External devices that don't support DMA protection are blocked", `${PW}\\Kernel DMA Protection`, "DeviceEnumerationPolicy", 0),
  own("SO-000230", "stig-fips", "Windows uses FIPS-compliant algorithms", registry(FIPS_KEY, "Enabled", eq(1)), option(FIPS_KEY, "Enabled", "dword", 1)),
  own("00-000175", "stig-secondary-logon", "The Secondary Logon service is off", { type: "service", name: "seclogon", expect: { start: "disabled", absent_ok: true } }, {
    type: "windows.service@1",
    setting: "seclogon",
    value: { name: "seclogon", startup: "disabled", state: "stopped", absent: "ok" },
  }),
  own("00-000125", "stig-copilot", "The Copilot app is removed", null, { type: "windows.remove_apps@1", value: { store_apps: ["Microsoft.Copilot"] } }),
  own("00-000031", "stig-bitlocker-startup", "BitLocker asks for more than the TPM at startup (set by the disk encryption policy)", registry(FVE, "UseAdvancedStartup", eq(1))),
  own("00-000031", "stig-bitlocker-tpm-pin", "BitLocker uses or requires a startup PIN (set by the disk encryption policy)", registry(FVE, "UseTPMPIN", oneOf(1, 2))),
  own("00-000032", "stig-bitlocker-pin-length", "BitLocker startup PINs have at least 6 digits (set by the disk encryption policy)", registry(FVE, "MinimumPIN", atLeast(6))),
  ...[
    ["00-000100", "iis", "Internet Information Services", "W3SVC"],
    ["00-000105", "snmp", "SNMP", "SNMP"],
    ["00-000110", "simple-tcpip", "Simple TCP/IP services", "simptcp"],
  ].map(([ids, id, name, svc]) => own(ids, `stig-no-${id}`, `${name} ${name.endsWith("s") && id !== "iis" ? "are" : "is"} not installed`, registry(`SYSTEM\\CurrentControlSet\\Services\\${svc}`, "Start", { op: "absent" }))),
  own("00-000115", "stig-no-telnet", "The telnet client is not installed", { type: "file", path: "C:\\Windows\\System32\\telnet.exe", expect: { exists: false } }),
  own("00-000120", "stig-no-tftp", "The TFTP client is not installed", { type: "file", path: "C:\\Windows\\System32\\TFTP.EXE", expect: { exists: false } }),
  own("00-000395", "stig-no-portproxy", "No port forwarding (portproxy) is set up", { type: "registry", hive: "HKLM", key: "SYSTEM\\CurrentControlSet\\Services\\PortProxy\\v4tov4\\tcp", expect: { op: "absent" } }),
];

// --- Red Hat Enterprise Linux 9 and 10 ------------------------------------------------------------

/** CIS control (the Red Hat family's) -> `RHEL 9 rules/RHEL 10 rules`, `-` = not in that STIG. */
const RHEL_MAP = `
kmod-cramfs 231195/-
kmod-usb-storage 291010/700850
kmod-atm 213045/-
kmod-can 213050/701100
kmod-firewire-core 213055/-
kmod-sctp 213060/701110
kmod-tipc 213065/701120
mount-home 231010/000530
mount-tmp 231015/000540
mount-var 231020/000550
mount-var-log 231025/000560
mount-var-log-audit 231030/000520
mount-var-tmp 231035/000570
mount-home-nodev 231045/400355
mount-home-nosuid 231050/400360
mount-dev-shm-nodev 231110/700135
mount-dev-shm-noexec 231115/700140
mount-dev-shm-nosuid 231120/700145
mount-tmp-nodev 231125/700150
mount-tmp-noexec 231130/700155
mount-tmp-nosuid 231135/700160
mount-var-nodev 231140/700165
mount-var-log-nodev 231145/700170
mount-var-log-noexec 231150/700175
mount-var-log-nosuid 231155/700180
mount-var-log-audit-nodev 231160/400400
mount-var-log-audit-noexec 231165/400405
mount-var-log-audit-nosuid 231170/400410
mount-var-tmp-nodev 231175/700185
mount-var-tmp-noexec 231180/700190
mount-var-tmp-nosuid 231185/700195
selinux-enforcing 431010/700420
selinux-policy 431015/700400
sysctl-kernel.randomize_va_space 213070/701130
sysctl-kernel.yama.ptrace_scope 213080/701140
sysctl-fs.protected_hardlinks 213030/701070
sysctl-fs.protected_symlinks 213035/701080
sysctl-kernel.dmesg_restrict 213010/701030
sysctl-kernel.kptr_restrict 213025/701060
sysctl-net.ipv4.tcp_syncookies 253010/800080
sysctl-net.ipv4.conf.all.accept_redirects 253015/800090
sysctl-net.ipv4.conf.all.accept_source_route 253020/800100
sysctl-net.ipv4.conf.all.log_martians 253025/800110
sysctl-net.ipv4.conf.default.log_martians 253030/800120
sysctl-net.ipv4.conf.all.rp_filter 253035/800130
sysctl-net.ipv4.conf.default.accept_redirects 253040/800140
sysctl-net.ipv4.conf.default.accept_source_route 253045/800150
sysctl-net.ipv4.conf.default.rp_filter 253050/800160
sysctl-net.ipv4.icmp_echo_ignore_broadcasts 253055/800170
sysctl-net.ipv4.icmp_ignore_bogus_error_responses 253060/800180
sysctl-net.ipv4.conf.all.send_redirects 253065/800190
sysctl-net.ipv4.conf.default.send_redirects 253070/800200
sysctl-net.ipv4.conf.all.forwarding 253075/800210
sysctl-net.ipv6.conf.all.accept_ra 254010/800220
sysctl-net.ipv6.conf.all.accept_redirects 254015/800230
sysctl-net.ipv6.conf.all.accept_source_route 254020/800240
sysctl-net.ipv6.conf.all.forwarding 254025/800250
sysctl-net.ipv6.conf.default.accept_ra 254030/800260
sysctl-net.ipv6.conf.default.accept_redirects 254035/800270
sysctl-net.ipv6.conf.default.accept_source_route 254040/800280
pkg-gpgcheck 214015/001030
pkg-firewalld 251010/200530
svc-firewalld 251015/200531
pkg-chrony 252010/200540
pkg-sudo 432010/200590
pkg-aide 651010/200630
pkg-auditd 653010/200660
svc-auditd 653015/200661
pkg-x-server 215070/-
gdm-absent -/200080
pkg-tftp-client -/200070
svc-journald 211040/500000
audit-at-boot 212055/500005
audit-rule-immutable 654275/900100
uid0-root-only 411100/600400
no-empty-passwords 611155/600460
login-defs-min-days 611075/600210
login-defs-max-days 411010/600100
login-defs-hash 611140/600740
login-defs-umask 412065/400325
useradd-inactive 411050/600160
pam-pwquality-minlen 611090/600220
pam-pwquality-maxrepeat 611125/600290
pam-pwquality-difok 611115/600260
su-restricted 432035/600500
sudo-password 611085/600560
sudo-reauth 432025/600530
sudo-timeout 432015/600540
`;

const file = (path, expect) => ({ type: "file", path, expect: { exists: true, ...expect } });
const conf = (path, key, value, sep = "\\s*=\\s*") => file(path, { pattern: `(?i)^\\s*${key}${sep}${value}\\s*$` });
const sysctlIs = (key, value) => ({ type: "sysctl", key, expect: eq(value) });
const PWQUALITY = "/etc/security/pwquality.conf";
const FAILLOCK = "/etc/security/faillock.conf";
const LOGIN_DEFS = "/etc/login.defs";
const AUDITD = "/etc/audit/auditd.conf";
const AUDIT_RULES = "/etc/audit/audit.rules"; // what augenrules makes of /etc/audit/rules.d
const SSH_DROPIN = "/etc/ssh/sshd_config.d/10-stig.conf";
const SUDOERS = "/etc/sudoers";
const CMDLINE = "/proc/cmdline";

const RHEL_VALUES = {
  "selinux-policy": { title: "SELinux uses the targeted policy", check: conf("/etc/selinux/config", "SELINUXTYPE", "targeted") },
  "sysctl-kernel.yama.ptrace_scope": { check: sysctlIs("kernel.yama.ptrace_scope", 1) },
  "sysctl-kernel.kptr_restrict": { check: sysctlIs("kernel.kptr_restrict", 1) },
  "login-defs-max-days": { title: "Passwords expire after at most 180 days", check: conf(LOGIN_DEFS, "PASS_MAX_DAYS", "([1-9]|[1-9][0-9]|1[0-7][0-9]|180)", "\\s+"), fix: { type: PASSWORD, value: { max_age_days: 180 } } },
  "login-defs-hash": { title: "New passwords are hashed with SHA-512", check: conf(LOGIN_DEFS, "ENCRYPT_METHOD", "SHA512", "\\s+") },
  "login-defs-umask": { title: "The default umask is 077", check: conf(LOGIN_DEFS, "UMASK", "0?077", "\\s+") },
  "useradd-inactive": { title: "Accounts are locked at most 35 days after their password expires", check: conf("/etc/default/useradd", "INACTIVE", "([0-9]|[12][0-9]|3[0-5])") },
  "pam-pwquality-minlen": {
    title: "Passwords are at least 15 characters (MyDM's pwquality drop-in)",
    check: conf("/etc/security/pwquality.conf.d/90-mydm.conf", "minlen", "(1[5-9]|[2-9][0-9])"),
    fix: { type: PASSWORD, value: { min_length: 15 } },
  },
  "pam-pwquality-difok": { title: "A new password differs from the old one in at least 8 characters", check: conf(PWQUALITY, "difok", "([89]|[1-9][0-9]+)") },
  "sudo-timeout": { title: "sudo asks for the password every time (timestamp_timeout=0 in /etc/sudoers)", check: file(SUDOERS, { pattern: "^\\s*Defaults\\s+([^#]*,)?\\s*timestamp_timeout\\s*=\\s*0\\s*(,|$)" }) },
  "sudo-reauth": { title: "sudo re-authentication is not turned off in /etc/sudoers" },
};

const rhelSysctl = (ids, key, value, title) => own(ids, `stig-sysctl-${key}`, title, sysctlIs(key, value), { type: SYSCTL, value: { values: { [key]: value } } });
const mountOption = (ids, name, path, o) => own(ids, `stig-mount-${name}-${o}`, `${path} is mounted with ${o}`, { type: "mount", path, expect: { options: [o] } });
/** Mode, owner and group of one path: one rule for the STIG's three. */
const perms = (ids, name, path, mode, title) =>
  own(ids, `stig-perms-${name}`, title ?? `${path} belongs to root${mode ? ` with mode ${mode}${mode === "0000" ? "" : " or stricter"}` : ""}`, file(path, { ...(mode ? { mode_max: mode } : {}), owner: "root", group: "root" }));
const pkg = (ids, name, installed = true) => own(ids, `stig-pkg-${name}`, `The ${name} package is ${installed ? "" : "not "}installed`, { type: "package", name, installed });
const running = (ids, unit, title) => own(ids, `stig-svc-${unit}`, title, { type: "service", name: unit, expect: { state: "running" } });
const off = (ids, unit, title) => own(ids, `stig-off-${unit}`, title, { type: "service", name: unit, expect: { state: "stopped", start: "disabled", absent_ok: true } });
/** Masked, not just disabled: the unit is a link to /dev/null, so the file exists and is empty. */
const masked = (ids, unit, title) => own(ids, `stig-masked-${unit.replace(/\.service$/, "")}`, `${title} (masked)`, file(`/etc/systemd/system/${unit}`, { no_pattern: "\\S" }));
const ssh = (ids, key, value, title) => own(ids, `stig-ssh-${key.toLowerCase()}`, `${title} (10-stig.conf)`, conf(SSH_DROPIN, key, value, "\\s+"));
const bootArg = (ids, id, arg, title) => own(ids, `stig-boot-${id}`, title, file(CMDLINE, { pattern: `(^|\\s)${arg}(\\s|$)` }));
const auditd = (ids, key, value, title) => own(ids, `stig-auditd-${key.replaceAll("_", "-")}`, title, conf(AUDITD, key, value));

const EXIT = "^\\s*-a\\s+(always,exit|exit,always)\\s+";
/** Running a program is audited; `arches`: DISA asks for a 32-bit and a 64-bit rule. */
function auditRun(ids, path, arches = false) {
  const name = path.split("/").pop();
  const rule = (id, arch, title) => own(ids, id, title, file(AUDIT_RULES, { pattern: `${EXIT}(-S\\s+all\\s+)?${arch}(-S\\s+(all|execve)\\s+)?-F\\s+path=${path}\\s+-F\\s+perm=x(\\s|$)` }));
  if (!arches) return [rule(`stig-audit-run-${name}`, "", `Running ${path} is audited`)];
  return ["b32", "b64"].map((a) => rule(`stig-audit-run-${name}-${a}`, `(-F\\s+arch=${a}\\s+)?`, `Running ${path} is audited (${a})`));
}
/** Changes to a file are audited for 32-bit and 64-bit programs; a `-w` watch covers both. */
const auditWrite = (ids, name, path) =>
  ["b32", "b64"].map((a) =>
    own(ids, `stig-audit-write-${name}-${a}`, `Changes to ${path} are audited (${a})`, file(AUDIT_RULES, { pattern: `(^\\s*-w\\s+${path}/?\\s+-p\\s+r?wx?a(\\s|$)|${EXIT}(-F\\s+arch=${a}\\s+)?(-S\\s+all\\s+)?-F\\s+(path|dir)=${path}/?\\s+-F\\s+perm=r?wx?a(\\s|$))` })),
  );
/** A system call is audited for people's sessions: one rule per call and architecture. */
const auditCalls = (ids, calls, what, arches = ["b32", "b64"]) =>
  calls.flatMap((call) =>
    arches.map((a) =>
      own(ids, `stig-audit-call-${call}-${a}`, `${what}: the ${call} system call is audited (${a})`, file(AUDIT_RULES, { pattern: `${EXIT}-F\\s+arch=${a}\\s+(-S\\s+\\S+\\s+)*-S\\s+(\\w+,)*${call}(,\\w+)*\\s+(-S\\s+\\S+\\s+)*-F\\s+auid>=1000\\s+-F\\s+auid!=(unset|-1|4294967295)(\\s|$)` })),
    ),
  );

/** Only these algorithms, in any order. */
const onlyOf = (key, names) => {
  const one = `(${names.map((n) => n.replaceAll(".", "\\.")).join("|")})`;
  return `(?i)^\\s*${key}\\s+${one}(,${one})*\\s*$`;
};
const CIPHERS = ["aes256-gcm@openssh.com", "aes256-ctr", "aes128-gcm@openssh.com", "aes128-ctr"];
const MACS = ["hmac-sha2-256-etm@openssh.com", "hmac-sha2-512-etm@openssh.com", "hmac-sha2-256", "hmac-sha2-512"];
const BACKENDS = "/etc/crypto-policies/back-ends";
const inOrder = (key, names) => `(?i)^\\s*${key}\\s+${names.join(",").replaceAll(".", "\\.")}\\s*$`;

const RHEL_OWN = [
  // Boot, kernel and file systems
  own("671010/000500", "stig-fips-mode", "FIPS mode is on (RHEL 10: only possible at installation)", sysctlIs("crypto.fips_enabled", 1)),
  own("215105/300010", "stig-crypto-policy", "The system-wide crypto policy is FIPS (the check doesn't read its algorithms)", file("/etc/crypto-policies/state/current", { pattern: "^\\s*FIPS\\s*$" })),
  bootArg("212035/700990", "vsyscall", "vsyscall=none", "The running kernel was started with vsyscall=none"),
  bootArg("212040/701000", "page-poison", "page_poison=1", "The running kernel was started with page_poison=1"),
  bootArg("212045/701010", "init-on-free", "init_on_free=1", "The running kernel was started with init_on_free=1"),
  bootArg("212050/701020", "pti", "pti=on", "The running kernel was started with pti=on"),
  own("212015/700980", "stig-boot-confirm-spawn", "The running kernel was started without systemd's interactive boot", file(CMDLINE, { no_pattern: "systemd\\.confirm_spawn" })),
  own("653120/500030", "stig-audit-backlog", "The audit queue isn't limited to fewer than 8192 events at boot", file(CMDLINE, { no_pattern: "(^|\\s)audit_backlog_limit=([0-9]{1,3}|[1-7][0-9]{3}|80[0-9]{2}|81[0-8][0-9]|819[01])(\\s|$)" })),
  own("431010/700420", "stig-selinux-live", "SELinux is enforcing now", file("/sys/fs/selinux/enforce", { pattern: "^1" })),
  perms("212030 212025/400350 400345", "grub-cfg", "/boot/grub2/grub.cfg"),
  rhelSysctl("213015/701040", "kernel.perf_event_paranoid", 2, "Only administrators can profile the kernel"),
  rhelSysctl("213020/701050", "kernel.kexec_load_disabled", 1, "Another kernel can't be loaded while running (until the next restart)"),
  rhelSysctl("213040/701090", "kernel.core_pattern", "|/bin/false", "Core dumps are thrown away"),
  rhelSysctl("213075/800030", "kernel.unprivileged_bpf_disabled", 1, "Only administrators can load BPF programs"),
  rhelSysctl("251045/800050", "net.core.bpf_jit_harden", 2, "The BPF compiler is hardened for every user"),
  own("213105/-", "stig-user-namespaces", "User namespaces are off (breaks rootless containers and browser sandboxes, so it is only tested)", sysctlIs("user.max_user_namespaces", 0)),
  own("291035/700860", "stig-kmod-bluetooth", "The bluetooth kernel module can't be loaded", { type: "kernel_module", name: "bluetooth", expect: { loadable: false } }),
  mountOption("231055/400365", "home", "/home", "noexec"),
  mountOption("231095/700120", "boot", "/boot", "nodev"),
  mountOption("231100/700125", "boot", "/boot", "nosuid"),
  mountOption("231105/700130", "boot-efi", "/boot/efi", "nosuid"),
  // Core dumps, idle sessions, Ctrl-Alt-Del
  own("213085/701150", "stig-coredump-size", "systemd-coredump keeps no process memory (ProcessSizeMax=0)", conf("/etc/systemd/coredump.conf", "ProcessSizeMax", "0")),
  own("213090/701160", "stig-coredump-storage", "systemd-coredump stores nothing (Storage=none)", conf("/etc/systemd/coredump.conf", "Storage", "none")),
  masked("213100/701180", "systemd-coredump.socket", "systemd-coredump is off"),
  masked("213115/701200", "kdump.service", "Kernel crash dumps (kdump) are off"),
  masked("211055/700970", "debug-shell.service", "The systemd debug shell is off"),
  masked("211050/700960", "ctrl-alt-del.target", "Ctrl-Alt-Del doesn't restart the system"),
  off("231040/701210", "autofs", "The automounter (autofs) is off"),
  own("211045/700950", "stig-ctrl-alt-del-burst", "Pressing Ctrl-Alt-Del repeatedly doesn't restart the system", conf("/etc/systemd/system.conf", "CtrlAltDelBurstAction", "none")),
  own("412035/700920", "stig-tmout", "Idle shells end after at most 10 minutes (TMOUT in /etc/profile.d/tmout.sh)", file("/etc/profile.d/tmout.sh", { pattern: "^\\s*(declare\\s+-xr\\s+|readonly\\s+|export\\s+)?TMOUT=([1-9]|[1-9][0-9]|[1-5][0-9]{2}|600)\\s*(;.*)?$" })),
  own("412080/-", "stig-idle-session", "Idle sessions end after 10 minutes (StopIdleSessionSec in logind.conf)", conf("/etc/systemd/logind.conf", "StopIdleSessionSec", "(600s?|10m(in)?)")),
  // Files
  perms("232055 232090 232095/400245 400000 400005", "group", "/etc/group", "0644"),
  perms("232060 232100 232105/400250 400010 400015", "group-backup", "/etc/group-", "0644"),
  perms("232065 232110 232115/400255 400020 400025", "gshadow", "/etc/gshadow", "0000"),
  perms("232070 232120 232125/400260 400030 400035", "gshadow-backup", "/etc/gshadow-", "0000"),
  perms("232075 232130 232135/400265 400040 400045", "passwd", "/etc/passwd", "0644"),
  perms("232080 232140 232145/400270 400050 400055", "passwd-backup", "/etc/passwd-", "0644"),
  perms("232270 232150 232155/400295 400060 400065", "shadow", "/etc/shadow", "0000"),
  perms("232085 232160 232165/400275 400070 400075", "shadow-backup", "/etc/shadow-", "0000"),
  perms("232025 232170 232175/400220 400080 400085", "var-log", "/var/log", "0755"),
  perms("232030 232180 232185/400225 400090 400095", "messages", "/var/log/messages", "0640"),
  perms("232103 232104/400195 400200", "etc-audit", "/etc/audit"),
  perms("-/900000", "auditd-conf", "/etc/audit/auditd.conf", "0640"),
  own("653085/400170", "stig-audit-log-dir", "/var/log/audit belongs to root", file("/var/log/audit", { owner: "root" })),
  own("252070/700680", "stig-no-shosts-equiv", "There is no /etc/ssh/shosts.equiv (other folders aren't searched)", { type: "file", path: "/etc/ssh/shosts.equiv", expect: { exists: false } }),
  // Packages and services
  ...[
    ["652010/200640", "rsyslog"],
    ["652015/200650", "rsyslog-gnutls"],
    ["653130/200662", "audispd-plugins"],
    ["291015/200560", "usbguard"],
    ["431025/200570", "policycoreutils"],
    ["431030/200580", "policycoreutils-python-utils"],
    ["433010/200600", "fapolicyd"],
    ["611175/200610", "pcsc-lite"],
    ["-/200612", "pcsc-lite-ccid"],
    ["611185/200620", "opensc"],
    ["215100/300000", "crypto-policies"],
    ["252065/200680", "libreswan"],
    ["255010/200720", "openssh-server"],
    ["255020/200722", "openssh-clients"],
    ["215085/200510", "nss-tools"],
    ["215080/200740", "gnutls-utils"],
    ["215095/200520", "s-nail"],
    ["215090/-", "rng-tools"],
    ["215075/-", "openssl-pkcs11"],
    ["-/200730", "pkcs11-provider"],
    ["-/200700", "cronie"],
    ["215101/200690", "postfix"],
  ].map(([ids, name]) => pkg(ids, name)),
  ...[
    ["215015/200090", "vsftpd"],
    ["215020/-", "sendmail"],
    ["215025/200010", "nfs-utils"],
    ["215040/200020", "telnet-server"],
    ["215045/200030", "gssproxy"],
    ["215050/-", "iprutils"],
    ["215055/200040", "tuned"],
    ["-/200060", "unbound"],
    ["215060/-", "tftp-server"],
  ].map(([ids, name]) => pkg(ids, name, false)),
  running("252015/200541", "chronyd", "Time synchronization (chronyd) is running"),
  running("255015/200721", "sshd", "The SSH server is running"),
  running("291020/200561", "usbguard", "USBGuard is running (not needed on virtual machines without USB)"),
  running("433015/200601", "fapolicyd", "Application control (fapolicyd) is running"),
  running("611180/200611", "pcscd.socket", "The smart card service is listening"),
  running("652020/200641", "rsyslog", "rsyslog is running"),
  running("211035/-", "rngd", "The random number service (rngd) is running"),
  own("252025/200542", "stig-chrony-port", "chrony doesn't serve time (port 0)", conf("/etc/chrony.conf", "port", "0", "\\s+")),
  own("252030/200543", "stig-chrony-cmdport", "chrony takes no commands from the network (cmdport 0)", conf("/etc/chrony.conf", "cmdport", "0", "\\s+")),
  own("214020/001040", "stig-dnf-localpkg-gpgcheck", "dnf checks the signatures of local packages", conf("/etc/dnf/dnf.conf", "localpkg_gpgcheck", "(1|true|yes)")),
  own("214035/200000", "stig-dnf-clean-requirements", "dnf removes dependencies nothing needs any more", conf("/etc/dnf/dnf.conf", "clean_requirements_on_remove", "(1|true|yes)")),
  // SSH: a drop-in read before Red Hat's own 50-redhat.conf, which would win over sshd_config
  ssh("255025/700010", "Banner", "/\\S+", "SSH shows a banner (the check doesn't compare it with the DoD banner)"),
  ssh("255030/500215", "LogLevel", "VERBOSE", "SSH logs at VERBOSE"),
  ssh("255035/700600", "PubkeyAuthentication", "yes", "SSH accepts public keys"),
  ssh("255040/700610", "PermitEmptyPasswords", "no", "SSH refuses empty passwords"),
  ssh("255045/700620", "PermitRootLogin", "no", "SSH refuses root sign-in"),
  ssh("255050/600640", "UsePAM", "yes", "SSH uses PAM"),
  ssh("255080/700630", "HostbasedAuthentication", "no", "SSH host-based authentication is off"),
  ssh("255085/700640", "PermitUserEnvironment", "no", "SSH ignores user environment files"),
  ssh("255090/700650", "RekeyLimit", "1G\\s+1h", "SSH renews its keys after 1 GB or an hour"),
  ssh("255095/700660", "ClientAliveCountMax", "1", "Unresponsive SSH clients are dropped at the first missed answer"),
  ssh("255100/700930", "ClientAliveInterval", "([1-9]|[1-9][0-9]|[1-5][0-9]{2}|600)", "Idle SSH sessions are checked at least every 10 minutes"),
  ssh("255135/700510", "GSSAPIAuthentication", "no", "SSH GSSAPI authentication is off"),
  ssh("255140/700520", "KerberosAuthentication", "no", "SSH Kerberos authentication is off"),
  ssh("255145/700530", "IgnoreRhosts", "yes", "SSH ignores .rhosts files"),
  ssh("255150/700540", "IgnoreUserKnownHosts", "yes", "SSH ignores people's known_hosts files for host-based sign-in"),
  ssh("255155/700550", "X11Forwarding", "no", "SSH X11 forwarding is off"),
  ssh("255160/700560", "StrictModes", "yes", "SSH checks the permissions of people's SSH files"),
  ssh("255165/700570", "PrintLastLog", "yes", "SSH shows the last sign-in"),
  ssh("255175/700580", "X11UseLocalhost", "yes", "SSH binds the X11 proxy to the local computer only"),
  own("255110 255105/400155 400150", "stig-perms-sshd-config", "/etc/ssh/sshd_config belongs to root (drop-in files aren't tested)", file("/etc/ssh/sshd_config", { owner: "root", group: "root" })),
  own("255064/300030", "stig-ssh-client-ciphers", "The SSH client offers only FIPS ciphers", file(`${BACKENDS}/openssh.config`, { pattern: onlyOf("Ciphers", CIPHERS) })),
  own("255070/300050", "stig-ssh-client-macs", "The SSH client offers only FIPS MACs", file(`${BACKENDS}/openssh.config`, { pattern: onlyOf("MACs", MACS) })),
  own("255065/300040", "stig-ssh-server-ciphers", "The SSH server offers only FIPS ciphers", file(`${BACKENDS}/opensshserver.config`, { pattern: onlyOf("Ciphers", CIPHERS) })),
  own("255075/-", "stig-ssh-server-macs", "The SSH server offers only FIPS MACs", file(`${BACKENDS}/opensshserver.config`, { pattern: onlyOf("MACs", MACS) })),
  own("-/300060", "stig-ssh-server-macs", "The SSH server offers only FIPS MACs, in DISA's order", file(`${BACKENDS}/opensshserver.config`, { pattern: inOrder("MACs", MACS) })),
  // Passwords, lockout, sign-in. MyDM's password setting always writes an unlock time, and DISA wants
  // accounts locked until an administrator unlocks them (0), so the lockout rules are report-only.
  own("411075/600410", "stig-faillock-deny", "Accounts lock after at most 3 failed sign-ins", conf(FAILLOCK, "deny", "[1-3]")),
  own("411080/600415", "stig-faillock-root", "root is locked out too", file(FAILLOCK, { pattern: "^\\s*even_deny_root\\s*$" })),
  own("411085/600420", "stig-faillock-interval", "Failed sign-ins are counted over at most 15 minutes", conf(FAILLOCK, "fail_interval", "([1-9]|[1-9][0-9]|[1-8][0-9]{2}|900)")),
  own("411090/600425", "stig-faillock-unlock", "Locked accounts stay locked until an administrator unlocks them", conf(FAILLOCK, "unlock_time", "0")),
  own("411105/600430", "stig-faillock-dir", "Failed sign-ins are kept across restarts (faillock dir)", conf(FAILLOCK, "dir", "/var/log/faillock")),
  own("412045/500020", "stig-faillock-audit", "Sign-in attempts with unknown names are logged", file(FAILLOCK, { pattern: "^\\s*audit\\s*$" })),
  own("611130/600300", "stig-pwquality-minclass", "Passwords use all four character classes", conf(PWQUALITY, "minclass", "4")),
  own("611120/600280", "stig-pwquality-maxclassrepeat", "Passwords hold at most 4 characters of one class in a row", conf(PWQUALITY, "maxclassrepeat", "[1-4]")),
  own("611105/600320", "stig-pwquality-dictcheck", "Passwords are checked against a dictionary", conf(PWQUALITY, "dictcheck", "[1-9][0-9]*")),
  ...[
    ["611100/600230", "ocredit", "a special character"],
    ["611065/600240", "lcredit", "a lower-case letter"],
    ["611110/600250", "ucredit", "an upper-case letter"],
    ["611070/600310", "dcredit", "a digit"],
  ].map(([ids, key, what]) => own(ids, `stig-pwquality-${key}`, `Passwords need at least ${what}`, conf(PWQUALITY, key, "-[1-9][0-9]*"))),
  own("611060/600405", "stig-pwquality-root", "Password rules apply to root too", file(PWQUALITY, { pattern: "^\\s*enforce_for_root\\s*$" })),
  own("611010/600485", "stig-pwquality-retry", "People get at most 3 tries to choose a good password", conf(PWQUALITY, "retry", "[1-3]")),
  own("412050/600200", "stig-fail-delay", "A failed sign-in waits at least 4 seconds", conf(LOGIN_DEFS, "FAIL_DELAY", "([4-9]|[1-9][0-9]+)", "\\s+")),
  own("411020/600120", "stig-create-home", "New people get a home directory", conf(LOGIN_DEFS, "CREATE_HOME", "yes", "\\s+")),
  ...[
    ["611025/600455", "system-auth"],
    ["611025/600455", "password-auth"],
  ].map(([ids, f]) => own(ids, `stig-pam-nullok-${f}`, `${f} allows no empty passwords`, file(`/etc/pam.d/${f}`, { no_pattern: "^[^#]*\\bnullok\\b" }))),
  ...[
    ["611030/600600", "system-auth"],
    ["611035/600610", "password-auth"],
  ].flatMap(([ids, f]) => [
    own(ids, `stig-pam-faillock-preauth-${f}`, `${f} asks pam_faillock before the password`, file(`/etc/pam.d/${f}`, { pattern: "^\\s*auth\\s+required\\s+(\\S*/)?pam_faillock\\.so\\s+(.*\\s)?preauth(\\s|$)" })),
    own(ids, `stig-pam-faillock-authfail-${f}`, `${f} counts failed sign-ins with pam_faillock`, file(`/etc/pam.d/${f}`, { pattern: "^\\s*auth\\s+(required|\\[default=die\\])\\s+(\\S*/)?pam_faillock\\.so\\s+(.*\\s)?authfail(\\s|$)" })),
    own(ids, `stig-pam-faillock-account-${f}`, `${f} refuses locked accounts with pam_faillock`, file(`/etc/pam.d/${f}`, { pattern: "^\\s*account\\s+required\\s+(\\S*/)?pam_faillock\\.so(\\s|$)" })),
  ]),
  ...[
    ["611040/600620", "password-auth"],
    ["611045/600630", "system-auth"],
  ].map(([ids, f]) => own(ids, `stig-pam-pwquality-${f}`, `${f} checks new passwords with pam_pwquality`, file(`/etc/pam.d/${f}`, { pattern: "^\\s*password\\s+(required|requisite)\\s+(\\S*/)?pam_pwquality\\.so(\\s|$)" }))),
  own("611145/600510", "stig-sudo-pam-succeed-if", "sudo has no way around the password (pam_succeed_if)", file("/etc/pam.d/sudo", { no_pattern: "pam_succeed_if" })),
  ...["targetpw", "rootpw", "runaspw"].map((x) => own("432020/600550", `stig-sudo-no-${x}`, `sudo asks for the person's own password (!${x} in /etc/sudoers)`, file(SUDOERS, { pattern: `^\\s*Defaults\\s+([^#]*,)?\\s*!${x}\\s*(,|$)` }))),
  own("432030/600520", "stig-sudo-no-all", "/etc/sudoers doesn't give everyone every right", file(SUDOERS, { no_pattern: "^\\s*ALL\\s+ALL\\s*=\\s*\\(ALL(:ALL)?\\)\\s*ALL\\s*$" })),
  // The audit daemon
  auditd("653020/-", "disk_error_action", "(syslog|single|halt)", "A disk error in auditing is reported or stops the system"),
  auditd("653025/-", "disk_full_action", "(syslog|single|halt)", "A full audit disk is reported or stops the system"),
  auditd("653035/500040", "space_left", "(2[5-9]|[3-9][0-9])%", "auditd warns when a quarter of its space is left"),
  auditd("653040/500205", "space_left_action", "email", "auditd warns by email when space gets low"),
  auditd("653045/500105", "admin_space_left", "5%", "auditd acts when 5% of its space is left"),
  auditd("653050/500110", "admin_space_left_action", "single", "The system goes to single-user mode when the audit disk is almost full"),
  auditd("653055/-", "max_log_file_action", "(rotate|single)", "Full audit logs are rotated"),
  auditd("653060/500045", "name_format", "(hostname|fqd|numeric)", "Audit records name the computer"),
  auditd("653065/500115", "overflow_action", "(syslog|single|halt)", "Lost audit records are reported or stop the system"),
  auditd("653070/500210", "action_mail_acct", "root", "Audit warnings go to root"),
  auditd("653075/500010", "local_events", "yes", "Local events are audited"),
  auditd("653095/-", "freq", "([1-9]|[1-9][0-9]|100)", "Audit records are written to disk at least every 100 records"),
  auditd("-/500125", "freq", "([1-9][0-9]{2,})", "Audit records are written to disk every 100 records or more (DISA's value for RHEL 10)"),
  auditd("653100/500120", "log_format", "enriched", "Audit records carry names as well as numbers"),
  auditd("653105/500015", "write_logs", "yes", "Audit records are written to disk"),
  // Audit rules
  own("654265/500035", "stig-audit-failure-mode", "The system stops when auditing fails (-f 2)", file(AUDIT_RULES, { pattern: "^\\s*-f\\s+2\\s*$" })),
  own("654270/-", "stig-audit-loginuid", "The sign-in ID in audit records can't be changed", file(AUDIT_RULES, { pattern: "^\\s*--loginuid-immutable\\s*$" })),
  ...["uid", "gid"].flatMap((x) =>
    ["b32", "b64"].map((a) =>
      own("654010/500300", `stig-audit-execpriv-${x}-${a}`, `Programs that run with root's rights are audited (${x}, ${a})`, file(AUDIT_RULES, { pattern: `${EXIT}-F\\s+arch=${a}\\s+-S\\s+execve\\s+-C\\s+${x}!=e${x}\\s+-F\\s+e${x}=0(\\s|$)` })),
    ),
  ),
  ...[
    ["654030/500320", "/usr/bin/umount"],
    ["654035/500330", "/usr/bin/chacl"],
    ["654040/500340", "/usr/bin/setfacl"],
    ["654045/500350", "/usr/bin/chcon"],
    ["654050/500360", "/usr/sbin/semanage"],
    ["654055/500370", "/usr/sbin/setfiles"],
    ["654060/500380", "/usr/sbin/setsebool"],
    ["654085/500420", "/usr/bin/chage"],
    ["654090/500430", "/usr/bin/chsh"],
    ["654095/500440", "/usr/bin/crontab"],
    ["654105/500460", "/usr/bin/kmod"],
    ["654110/500470", "/usr/bin/newgrp"],
    ["654115/500480", "/usr/sbin/pam_timestamp_check"],
    ["654125/500500", "/usr/sbin/postdrop"],
    ["654130/500510", "/usr/sbin/postqueue"],
    ["654135/500520", "/usr/bin/ssh-agent"],
    ["654140/500530", "/usr/libexec/openssh/ssh-keysign"],
    ["654145/500540", "/usr/bin/su"],
    ["654150/500550", "/usr/bin/sudo"],
    ["654155/500560", "/usr/bin/sudoedit"],
    ["654160/500570", "/usr/sbin/unix_chkpwd"],
    ["654165/500580", "/usr/sbin/unix_update"],
    ["654170/500590", "/usr/sbin/userhelper"],
    ["654175/500600", "/usr/sbin/usermod"],
    ["654176/500605", "/usr/sbin/useradd"],
    ["654180/-", "/usr/bin/mount"],
    ["654185/500620", "/usr/sbin/init"],
    ["654190/500630", "/usr/sbin/poweroff"],
    ["654195/500640", "/usr/sbin/reboot"],
    ["654200/500650", "/usr/sbin/shutdown"],
  ].flatMap(([ids, path]) => auditRun(ids, path)),
  ...auditRun("654100/500450", "/usr/bin/gpasswd", true),
  ...auditRun("654120/500490", "/usr/bin/passwd", true),
  ...auditCalls("654015/500780", ["chmod", "fchmod", "fchmodat"], "Permission changes"),
  ...auditCalls("-/500780", ["fchmodat2"], "Permission changes"),
  ...auditCalls("654020/500790", ["chown", "fchown", "fchownat", "lchown"], "Owner changes"),
  ...auditCalls("654065/500810", ["rename", "renameat", "rmdir", "unlink", "unlinkat"], "Renamed and deleted files"),
  ...auditCalls("-/500810", ["renameat2"], "Renamed and deleted files"),
  ...auditCalls("654075/500400", ["delete_module"], "Kernel modules"),
  ...auditCalls("654080/500410", ["init_module", "finit_module"], "Kernel modules"),
  ...auditCalls("-/500610", ["mount"], "Mounting"),
  ...auditCalls("654205/500660", ["umount"], "Unmounting", ["b32"]),
  ...auditCalls("654210/500670", ["umount2"], "Unmounting"),
  ...[
    ["654215/500680", "sudoers", "/etc/sudoers"],
    ["654220/500690", "sudoers-d", "/etc/sudoers.d"],
    ["654225/500700", "group", "/etc/group"],
    ["654230/500710", "gshadow", "/etc/gshadow"],
    ["654235/500720", "opasswd", "/etc/security/opasswd"],
    ["654240/500730", "passwd", "/etc/passwd"],
    ["654245/500740", "shadow", "/etc/shadow"],
    ["654250/500750", "faillock", "/var/log/faillock"],
    ["654255/500760", "lastlog", "/var/log/lastlog"],
  ].flatMap(([ids, name, path]) => auditWrite(ids, name, path)),
];

// --- Assembly -------------------------------------------------------------------------------------

/** The templates: `stig` names the rule list, `column` the side of `a/b` ids, `target` the CIS column. */
export const STIG_TARGETS = [
  { slug: "windows11", name: "Windows 11", systems: "Windows 11 Enterprise PCs", platform: "windows", stig: "windows11", column: 0, target: "w", map: WINDOWS_MAP, values: WINDOWS_VALUES, own: WINDOWS_OWN },
  { slug: "rhel9", name: "RHEL 9 family", systems: "Red Hat Enterprise Linux 9, Rocky Linux 9 and AlmaLinux 9", platform: "linux", stig: "rhel9", column: 0, target: "r", map: RHEL_MAP, values: RHEL_VALUES, own: RHEL_OWN },
  { slug: "rhel10", name: "RHEL 10 family", systems: "Red Hat Enterprise Linux 10, Rocky Linux 10 and AlmaLinux 10", platform: "linux", stig: "rhel10", column: 1, target: "r", map: RHEL_MAP, values: RHEL_VALUES, own: RHEL_OWN },
];

const ORDER = ["high", "medium", "low"];

/**
 * The controls of one template, each with `stig` (full rule IDs) and the category of the most severe.
 * Throws on a rule ID the STIG doesn't have, a map line without a CIS control and a double rule id.
 */
export function stigControls(t, cisControls) {
  const s = STIGS[t.stig];
  const severity = new Map(ORDER.flatMap((cat) => s.rules[cat].trim().split(/\s+/).map((id) => [id, cat])));
  const pick = (ids) => {
    const sides = ids.split("/");
    const mine = (sides.length === 1 ? sides[0] : sides[t.column]).trim();
    return mine === "-" ? [] : mine.split(/\s+/);
  };
  const out = [];
  const seen = new Set();
  const add = (c, ids) => {
    if (!ids.length) return;
    for (const id of ids) if (!severity.has(id)) throw new Error(`${t.slug}: ${c.id} cites ${s.prefix}${id}, which ${s.title} ${s.version} doesn't have`);
    if (seen.has(c.id)) throw new Error(`${t.slug}: two rules called ${c.id}`);
    seen.add(c.id);
    out.push({ ...c, stig: ids.map((id) => s.prefix + id), severity: ORDER.find((cat) => ids.some((id) => severity.get(id) === cat)) });
  };
  const used = new Set();
  for (const line of t.map.trim().split("\n")) {
    const [id, ...rest] = line.split(" ");
    const found = cisControls.filter((c) => c.id === id && Object.keys(c.refs).some((k) => k.startsWith(t.target)));
    if (found.length !== 1) throw new Error(`${t.slug}: ${found.length} CIS controls called ${id}`);
    used.add(id);
    const change = t.values[id];
    const base = found[0];
    add({ ...base, ...(typeof change === "function" ? change(base) : change) }, pick(rest.join(" ")));
  }
  for (const id of Object.keys(t.values)) if (!used.has(id)) throw new Error(`${t.slug}: a value for ${id}, which the map doesn't have`);
  for (const o of t.own) add(o.control, pick(o.ids));
  return { controls: out, stig: s, total: severity.size };
}
